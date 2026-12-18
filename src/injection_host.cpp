// ManualMap host-side staging + LoadLibraryX for the vein::inject facade.
// (Entry points declared in injection_host.hpp; see vein.hpp for the stable
// public API.)
//
// ManualMap (PRD FR-7): the host performs the memory-only stages
// (Map, Reloc, Cookie, Protect) with NtWriteVirtualMemory/NtProtectVirtualMemory
// before the in-target shellcode tail (Imports, Exception, TLS, DllMain)
// runs in the target. This split is deliberate: relocations and the
// security-cookie regeneration are pure data transforms on a local image
// buffer, and section protection requires only the section table the host
// already parsed - doing them host-side keeps the in-target stub small and
// free of host addresses (the legacy implementation baked both into RWX
// shellcode, which is exactly the bug class PRD FR-7 removes). Stage order
// in the pipeline is still Map -> Reloc -> Cookie -> Imports -> Exception
// -> TLS -> Protect -> DllMain; Protect happens host-side before any
// mapped-image code can run (the import/TLS shellcode never executes code
// from the image itself), so DllMain still sees the final protections.
//
// LoadLibraryX (PRD FR-6): the wide DLL path is written into a remote
// buffer and the in-target LoadLibraryW resolver module (M2) is executed
// with the path as its argument.
//
// Loader variants (PRD FR-12, M7): LoadLibraryExW and LdrLoadDll share one
// request block (loader_types.hpp) written into the stub data page; the
// wide path + result/status slots live in host-owned remote allocations
// that outlive the stub page, mirroring the ManualMap result-slot
// discipline.

#include <Windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "pe/pe.hpp"
#include "vein/codegen/loader_types.hpp"
#include "vein/codegen/manual_map_modules.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/core/result.hpp"
#include "vein/nt/ntdll.hpp"
#include "vein/pe/image.hpp"
#include "vein/process/memory.hpp"
#include "vein/process/process.hpp"
#include "vein/remote/engine.hpp"
#include "injection_host.hpp"
#include "vein/remote/engine_impl.hpp"
#include "vein/vein.hpp"

#include "vein/codegen/api_modules.hpp"
#include "vein/codegen/compiler.hpp"

namespace vein
{

namespace
{

auto align_up64(std::uint64_t value, std::uint64_t alignment) -> std::uint64_t
{
  return (value + alignment - 1) & ~(alignment - 1);
}

// RVA -> file offset (reading structures out of the FILE image).
auto rva_to_offset(const Image& image, std::uint32_t rva) -> std::uint64_t
{
  for (const auto& sec : image.sections())
  {
    const std::uint64_t begin = sec.virtual_address;
    const std::uint64_t span = sec.virtual_size != 0 ? sec.virtual_size : sec.raw_size;
    if (rva >= begin && rva < begin + span)
      return static_cast<std::uint64_t>(sec.raw_ptr) + (rva - begin);
  }
  return static_cast<std::uint64_t>(rva);  // headers region
}

template <class T>
auto read_at(const Image& image, std::uint64_t offset) -> T
{
  T value{};
  if (offset + sizeof(T) <= image.bytes().size())
    std::memcpy(&value, image.bytes().data() + offset, sizeof(T));
  return value;
}

// Applies the host-side stages to a mapped image: base relocations, security
// cookie, TLS/delay-import VA normalization. Source values are always read
// from the file image (`image`); patches are written through `write_rva`,
// which is either a local mapped-image buffer (copy path) or RemoteMemory
// against a mapped view/private allocation (section-view path), so the same
// code works for both sinks without rewriting the whole image on the view
// path. `image_base` is the final in-target image base (map base + shift).
template <class WriteRva>
auto prepare_mapped_image(const Image& image, std::uint64_t image_base, WriteRva&& write_rva,
                          std::uint64_t& cookie_va_out) -> Result<void>
{
  const std::uint64_t preferred = image.image_base();
  const std::int64_t delta = static_cast<std::int64_t>(image_base) - static_cast<std::int64_t>(preferred);
  cookie_va_out = 0;

  // --- Relocations (DIR64 x64 / HIGHLOW x86) ---
  const auto reloc = image.directory(5);
  if (delta != 0 && reloc.valid())
  {
    const std::uint64_t end = rva_to_offset(image, reloc.rva) + reloc.size;
    std::uint64_t cursor = rva_to_offset(image, reloc.rva);
    while (cursor + 8 <= end && cursor + 8 <= image.bytes().size())
    {
      const auto page_rva = read_at<std::uint32_t>(image, cursor);
      const auto block_size = read_at<std::uint32_t>(image, cursor + 4);
      if (block_size < 8 || cursor + block_size > end)
        break;
      if (page_rva == 0)
        break;
      const std::uint64_t count = (block_size - 8) / 2;
      for (std::uint64_t i = 0; i < count; ++i)
      {
        const std::uint16_t entry = read_at<std::uint16_t>(image, cursor + 8 + i * 2);
        const std::uint16_t type = static_cast<std::uint16_t>(entry >> 12);
        const std::uint16_t off = static_cast<std::uint16_t>(entry & 0xFFF);
        const std::uint64_t patch_rva = static_cast<std::uint64_t>(page_rva) + off;
        const std::uint64_t patch_off = rva_to_offset(image, static_cast<std::uint32_t>(patch_rva));
        if (image.arch() == Arch::X64 && type == 10)  // DIR64
        {
          auto value = read_at<std::uint64_t>(image, patch_off);
          value = static_cast<std::uint64_t>(static_cast<std::int64_t>(value) + delta);
          if (auto wr = write_rva(patch_rva, &value, sizeof(value)); !wr)
            return wr;
        }
        else if (image.arch() == Arch::X86 && type == 3)  // HIGHLOW
        {
          auto value = read_at<std::uint32_t>(image, patch_off);
          value = static_cast<std::uint32_t>(static_cast<std::int64_t>(value) + delta);
          if (auto wr = write_rva(patch_rva, &value, sizeof(value)); !wr)
            return wr;
        }
      }
      cursor += block_size;
    }
    if (cursor < end)
      return Result<void>::err(ErrorCode::InvalidImage, "malformed base relocation directory");
  }

  // --- Security cookie (realigned value + mapped VA in load config) ---
  const auto load_cfg_dir = image.directory(10);
  if (load_cfg_dir.valid())
  {
    const std::uint64_t lc_off = rva_to_offset(image, load_cfg_dir.rva);
    if (image.arch() == Arch::X64)
    {
      const auto cookie_field = read_at<std::uint64_t>(image, lc_off + 88);
      if (cookie_field != 0)
      {
        const std::uint64_t va = cookie_field + static_cast<std::uint64_t>(delta);
        cookie_va_out = va;
        // Tick-seeded xorshift (same scheme for both widths; value differs).
        std::uint64_t seed = static_cast<std::uint64_t>(::GetTickCount64()) ^ va ^ 0x9E3779B97F4A7C15ull;
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed &= ~0xFFFFull;
        if (auto wr = write_rva(va - image_base, &seed, sizeof(seed)); !wr)
          return Result<void>::err(ErrorCode::InvalidImage, "security cookie out of range");
        // Store the mapped VA in the load-config copy (loader semantics).
        if (auto wr = write_rva(load_cfg_dir.rva + 88, &va, sizeof(va)); !wr)
          return wr;
      }
    }
    else if (image.arch() == Arch::X86)
    {
      const auto cookie_field = read_at<std::uint32_t>(image, lc_off + 60);
      if (cookie_field != 0)
      {
        const auto va = static_cast<std::uint32_t>(cookie_field + static_cast<std::uint64_t>(delta));
        cookie_va_out = va;
        std::uint32_t seed = static_cast<std::uint32_t>(::GetTickCount64()) ^ va ^ 0x9E3779B9u;
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed &= ~0xFFFFu;
        if (auto wr = write_rva(static_cast<std::uint64_t>(va) - image_base, &seed, sizeof(seed)); !wr)
          return Result<void>::err(ErrorCode::InvalidImage, "security cookie out of range");
        if (auto wr = write_rva(load_cfg_dir.rva + 60, &va, sizeof(va)); !wr)
          return wr;
      }
    }
  }

  // --- Delay-import descriptors: VA-based -> RVA-based ---
  const auto delay = image.directory(13);
  if (delay.valid())
  {
    std::uint64_t cursor = rva_to_offset(image, delay.rva);
    const std::uint64_t end = cursor + delay.size;
    std::uint64_t mapped_rva = delay.rva;
    while (cursor + 32 <= end && cursor + 32 <= image.bytes().size())
    {
      auto attrs = read_at<std::uint32_t>(image, cursor);
      auto name = read_at<std::uint32_t>(image, cursor + 4);
      if (name == 0)
        break;
      if ((attrs & 1u) == 0)  // VA-based
      {
        auto fix = [&](std::uint32_t field_off) -> Result<void> {
          const auto va = read_at<std::uint32_t>(image, cursor + field_off);
          if (va == 0)
            return Result<void>::ok();
          const auto rva = static_cast<std::uint32_t>(static_cast<std::uint64_t>(va) - preferred);
          return write_rva(mapped_rva + field_off, &rva, sizeof(rva));
        };
        if (auto r = fix(4); !r)
          return r;
        if (auto r = fix(12); !r)
          return r;
        if (auto r = fix(16); !r)
          return r;
        attrs |= 1u;
        if (auto wr = write_rva(mapped_rva, &attrs, sizeof(attrs)); !wr)
          return wr;
      }
      cursor += 32;
      mapped_rva += 32;
    }
  }

  // --- TLS directory: VAs -> absolute mapped VAs, callbacks relocated ---
  const auto tls = image.directory(9);
  if (tls.valid())
  {
    const std::uint64_t tls_off = rva_to_offset(image, tls.rva);
    auto fix_va = [&](std::uint64_t field_off, bool is64) -> Result<void> {
      if (is64)
      {
        const auto va = read_at<std::uint64_t>(image, tls_off + field_off);
        if (va != 0)
        {
          const std::uint64_t mapped = va + static_cast<std::uint64_t>(delta);
          if (auto wr = write_rva(tls.rva + field_off, &mapped, sizeof(mapped)); !wr)
            return Result<void>::err(ErrorCode::InvalidImage, "TLS directory out of range");
        }
      }
      else
      {
        const auto va = read_at<std::uint32_t>(image, tls_off + field_off);
        if (va != 0)
        {
          const auto mapped = static_cast<std::uint32_t>(va + static_cast<std::uint64_t>(delta));
          if (auto wr = write_rva(tls.rva + field_off, &mapped, sizeof(mapped)); !wr)
            return Result<void>::err(ErrorCode::InvalidImage, "TLS directory out of range");
        }
      }
      return Result<void>::ok();
    };
    const bool is64 = image.arch() == Arch::X64;
    if (auto r = fix_va(0, is64); !r)
      return r;
    if (auto r = fix_va(is64 ? 8 : 4, is64); !r)
      return r;
    if (auto r = fix_va(is64 ? 16 : 8, is64); !r)
      return r;
    // Callbacks array: each non-null entry is a preferred VA. NOTE: the
    // Relocations stage above already applied DIR64/HIGHLOW fixes to these
    // pointers, so they are already mapped VAs here. Only the
    // AddressOfCallBacks field itself (a raw directory VA) still needs the
    // delta; adding it to the entries again would double-apply the rebase
    // and point the callbacks into unmapped space (RIP=0 style faults).
    const std::uint64_t cb_field = is64 ? 24 : 12;
    std::uint64_t cb_va = 0;
    if (is64)
      cb_va = read_at<std::uint64_t>(image, tls_off + cb_field);
    else
      cb_va = read_at<std::uint32_t>(image, tls_off + cb_field);
    if (cb_va != 0)
    {
      if (auto r = fix_va(cb_field, is64); !r)
        return r;
    }
  }

  return Result<void>::ok();
}

// Maps a section characteristic to a protect constant (loader rules).
auto section_protect(std::uint32_t characteristics) -> std::uint32_t
{
  constexpr std::uint32_t kExec = 0x20000000;
  constexpr std::uint32_t kRead = 0x40000000;
  constexpr std::uint32_t kWrite = 0x80000000;
  const bool x = (characteristics & kExec) != 0;
  const bool r = (characteristics & kRead) != 0;
  const bool w = (characteristics & kWrite) != 0;
  if (x && w)
    return PAGE_EXECUTE_READWRITE;
  if (x)
    return PAGE_EXECUTE_READ;
  if (w)
    return PAGE_READWRITE;
  if (r)
    return PAGE_READONLY;
  return PAGE_READWRITE;  // conservative: never EXECUTE_READWRITE for unknown
}

auto rounded_image_shift(std::uint32_t image_shift) -> std::uint64_t
{
  if (image_shift == 0)
    return 0;
  constexpr std::uint64_t kAllocGranularity = 0x10000ull;
  return (static_cast<std::uint64_t>(image_shift) + kAllocGranularity - 1) & ~(kAllocGranularity - 1);
}

// Tries to map the file image as a SEC_IMAGE section view into the target and
// flip the whole view to RWX for staging (the final protection pass restores
// per-section protections; no RWX is left behind). Returns false on any
// failure so the caller can transparently fall back to allocate+copy. The
// x86-host -> x64-target combination is deliberately excluded: the WOW64
// NtMapViewOfSection pointer-width path is not verified, so it uses the copy
// fallback per the M9 plan.
auto try_section_view(const Image& image, const Process& process, const RemoteMemory& mem,
                      std::size_t size_of_image, std::uintptr_t& out_base) -> bool
{
  if (image.source_path().empty())
    return false;
  if (sizeof(void*) == sizeof(std::uint32_t) && process.arch() == Arch::X64)
    return false;

  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.create_section == nullptr || ntdll.map_view_of_section == nullptr)
    return false;

  HANDLE file = ::CreateFileW(image.source_path().c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE)
    return false;

  HANDLE section = nullptr;
  const nt::NtStatus status =
      ntdll.create_section(&section, SECTION_ALL_ACCESS, nullptr, nullptr, PAGE_READONLY, SEC_IMAGE, file);
  ::CloseHandle(file);
  if (!nt::nt_success(status) || section == nullptr)
  {
    if (section != nullptr)
      ::CloseHandle(section);
    return false;
  }

  auto mapped = mem.map_view(section, size_of_image, PAGE_READONLY);
  ::CloseHandle(section);
  if (!mapped)
    return false;
  const std::uintptr_t base = mapped.value();

  if (auto pr = mem.protect(base, size_of_image, PAGE_EXECUTE_READWRITE); !pr)
  {
    (void)mem.unmap_view(base);
    return false;
  }
  out_base = base;
  return true;
}

// M9 clean data directories: after the image is protected (and DllMain ran),
// zero the selected Optional Header DataDirectory entries so the mapped image
// no longer advertises import/exception/reloc/debug/TLS/load-config/bound/IAT/
// delay-import metadata. Export (0) and Resource (2) stay intact, and the
// resolved tables inside sections are untouched. Only the header page span
// holding the directory array is temporarily RW (never RWX), then restored
// to PAGE_READONLY.
auto clean_data_directories(const Image& image, const RemoteMemory& mem, std::uintptr_t image_base)
    -> Result<void>
{
  auto make_err = [](ErrorCode code, const char* msg) {
    return Result<void>::err(code, msg);
  };
  const auto bytes = image.bytes();
  if (bytes.size() < 0x40)
    return make_err(ErrorCode::InvalidImage, "headers too small");
  const std::uint64_t nt = read_at<std::uint32_t>(image, 0x3C);
  if (nt + 24 > bytes.size() || std::memcmp(bytes.data() + nt, "PE\0\0", 4) != 0)
    return make_err(ErrorCode::InvalidImage, "PE signature not found");
  const std::uint64_t opt = nt + 24;
  if (opt + 2 > bytes.size())
    return make_err(ErrorCode::InvalidImage, "optional header truncated");
  const std::uint16_t magic = read_at<std::uint16_t>(image, opt);
  if (magic != 0x10B && magic != 0x20B)
    return make_err(ErrorCode::InvalidImage, "unexpected optional header magic");
  const bool pe64 = magic == 0x20B;
  const std::uint64_t dir_off = opt + (pe64 ? 112 : 96);
  const std::uint64_t num_dirs_off = opt + (pe64 ? 108 : 92);
  if (num_dirs_off + 4 > bytes.size())
    return make_err(ErrorCode::InvalidImage, "NumberOfRvaAndSizes truncated");
  const std::uint32_t num_dirs = read_at<std::uint32_t>(image, num_dirs_off);
  const std::uint32_t capped = std::min<std::uint32_t>(num_dirs, 16);
  if (capped == 0)
    return Result<void>::ok();
  if (dir_off + static_cast<std::uint64_t>(capped) * 8 > bytes.size())
    return make_err(ErrorCode::InvalidImage, "data directory array truncated");

  constexpr std::uint64_t kPageMask = 0xFFF;  // HEADER pages are 4KB-aligned
  const std::uint64_t span_begin = dir_off & ~kPageMask;
  const std::uint64_t span_end = (dir_off + static_cast<std::uint64_t>(capped) * 8 + kPageMask) & ~kPageMask;
  if (span_end <= span_begin || span_end > image.size_of_image())
    return make_err(ErrorCode::InvalidImage, "data directory header span out of range");

  // GuardCF active -> keep the LoadConfig directory (entry 10).
  bool guard_cf_active = false;
  const auto load_config = image.directory(10);
  if (load_config.valid() && load_config.size >= (pe64 ? 0x94u : 0x74u))
  {
    const std::uint64_t guard_off = pe64 ? 0x90 : 0x70;
    std::uint8_t buf[0x98]{};
    const std::size_t want = static_cast<std::size_t>(guard_off) + 4;
    if (auto r = mem.read(image_base + load_config.rva, buf, want); r)
    {
      std::uint32_t guard_flags = 0;
      std::memcpy(&guard_flags, buf + guard_off, sizeof(guard_flags));
      // IMAGE_GUARD_CF_INSTRUMENTED | CFW_INSTRUMENTED | CF_FUNCTION_TABLE_PRESENT.
      guard_cf_active = (guard_flags & 0x700u) != 0;
    }
    else
    {
      // Cannot inspect the GuardFlags safely: keep LoadConfig.
      guard_cf_active = true;
    }
  }

  const std::size_t span_size = static_cast<std::size_t>(span_end - span_begin);
  if (auto pr = mem.protect(image_base + span_begin, span_size, PAGE_READWRITE); !pr)
    return Result<void>::err(pr.error());

  static constexpr std::uint32_t kCleanDirs[] = {
      1,   // Import
      3,   // Exception
      5,   // BaseReloc
      6,   // Debug
      9,   // TLS
      10,  // LoadConfig (skipped when GuardCF active)
      11,  // BoundImport
      12,  // IAT
      13,  // DelayImport
  };
  Result<void> write_result = Result<void>::ok();
  for (const std::uint32_t id : kCleanDirs)
  {
    if (id >= capped)
      continue;
    if (id == 10 && guard_cf_active)
      continue;
    const std::uint8_t zero[8]{};
    const std::uintptr_t addr = image_base + static_cast<std::uintptr_t>(dir_off + id * 8);
    if (auto w = mem.write(addr, zero, sizeof(zero)); !w)
    {
      write_result = Result<void>::err(w.error());
      break;
    }
  }

  if (auto pr = mem.protect(image_base + span_begin, span_size, PAGE_READONLY); !pr)
  {
    if (write_result)
      return Result<void>::err(pr.error());
  }
  return write_result;
}

auto map_stage_name(MapStage stage) -> const char*
{
  switch (stage)
  {
    case MapStage::Map: return "Map";
    case MapStage::Reloc: return "Reloc";
    case MapStage::Cookie: return "Cookie";
    case MapStage::Imports: return "Imports";
    case MapStage::Exception: return "Exception";
    case MapStage::Tls: return "Tls";
    case MapStage::Protect: return "Protect";
    case MapStage::DllMain: return "DllMain";
    case MapStage::Done: return "Done";
    case MapStage::SectionMap: return "SectionMap";
    case MapStage::LoaderLock: return "LoaderLock";
    case MapStage::LoaderTls: return "LoaderTls";
    case MapStage::Cleanup: return "Cleanup";
    default: return "None";
  }
}

auto to_map_stage(std::uint32_t stage) -> MapStage
{
  switch (stage)
  {
    case 1: return MapStage::Map;
    case 2: return MapStage::Reloc;
    case 3: return MapStage::Cookie;
    case 4: return MapStage::Imports;
    case 5: return MapStage::Exception;
    case 6: return MapStage::Tls;
    case 7: return MapStage::Protect;
    case 8: return MapStage::DllMain;
    case 9: return MapStage::Done;
    case 10: return MapStage::SectionMap;
    case 11: return MapStage::LoaderLock;
    case 12: return MapStage::LoaderTls;
    case 13: return MapStage::Cleanup;
    default: return MapStage::None;
  }
}

}  // namespace

// ---------------------------------------------------------------------------
// LoadLibraryX (detail::inject_load_library, declared in vein.hpp)
// ---------------------------------------------------------------------------
namespace detail
{

auto inject_load_library(Process& process, const Image& image, remote::ExecutionMethod method,
                         const Options& options) -> Result<InjectionResult>
{
  if (!image.is_dll())
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "image is not a DLL");
  if (image.source_path().empty())
    return Result<InjectionResult>::err(ErrorCode::InvalidImage,
                                        "LoadLibraryX requires a file-backed image (source path unknown)");

  RemoteMemory mem(process);
  const std::wstring path = image.source_path().wstring();
  const std::size_t path_bytes = (path.size() + 1) * sizeof(wchar_t);

  auto alloc = mem.requires_low_addresses() ? mem.allocate_low(path_bytes, PAGE_READWRITE)
                                            : mem.allocate(0, path_bytes, PAGE_READWRITE);
  if (!alloc)
    return Result<InjectionResult>::err(alloc.error());
  const std::uintptr_t remote_path = alloc.value();

  struct Guard
  {
    const RemoteMemory& mem;
    std::uintptr_t base;
    bool armed{true};
    ~Guard()
    {
      if (armed)
        (void)mem.free(base);
    }
  } guard{mem, remote_path};

  if (auto w = mem.write(remote_path, path.c_str(), path_bytes); !w)
    return Result<InjectionResult>::err(w.error());

  remote::RemoteExecutor executor(process);
  auto outcome = executor.execute_injection(
      method, process.arch(), options,
      [](auto& cc) {
        using Traits = typename std::decay_t<decltype(cc)>::TraitsType;
        (void)cc.template emit_module<codegen::LoadLibraryModule<Traits>>();
      },
      [&remote_path, &path_bytes](const remote::RemoteExecutor::DeployInfo& info)
          -> Result<std::pair<std::uint64_t, std::uint64_t>> {
        const std::uint64_t routine = info.symbol_address("LoadLibraryW");
        if (routine == 0)
          return Result<std::pair<std::uint64_t, std::uint64_t>>::err(ErrorCode::InternalError,
                                                                       "LoadLibraryW symbol not emitted");
        return Result<std::pair<std::uint64_t, std::uint64_t>>::ok({routine, remote_path});
      },
      "LoadLibraryW");
  if (!outcome)
  {
    // On timeout the remote thread may still read the path buffer; leak it
    // (same discipline as the stub region in remote/engine.cpp).
    if (outcome.error().code == ErrorCode::Timeout)
      guard.armed = false;
    return Result<InjectionResult>::err(outcome.error());
  }

  InjectionResult result{};
  result.image_base_or_module = outcome.value().result;
  result.module_result = static_cast<std::int64_t>(outcome.value().result);
  result.win32_error = outcome.value().win32_error;
  result.stage = MapStage::None;  // LoadLibraryX has no ManualMap stages
  result.timed_out = outcome.value().timed_out;
  result.remote_alloc_base = remote_path;
  result.remote_alloc_size = path_bytes;
  guard.armed = false;  // path buffer freed below explicitly (keep base for reporting? freed now)
  (void)mem.free(remote_path);
  return Result<InjectionResult>::ok(result);
}

}  // namespace detail

// ---------------------------------------------------------------------------
// Loader variants (detail::inject_loader, FR-12/M7)
// ---------------------------------------------------------------------------
namespace detail
{

auto inject_loader(Process& process, const Image& image, LoaderKind kind, remote::ExecutionMethod method,
                   const Options& options) -> Result<InjectionResult>
{
  if (!image.is_dll())
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "image is not a DLL");
  if (image.source_path().empty())
    return Result<InjectionResult>::err(ErrorCode::InvalidImage,
                                        "loader injection requires a file-backed image (source path unknown)");

  RemoteMemory mem(process);
  const std::wstring path = image.source_path().wstring();
  const std::size_t path_bytes = (path.size() + 1) * sizeof(wchar_t);

  auto alloc_path = mem.requires_low_addresses() ? mem.allocate_low(path_bytes, PAGE_READWRITE)
                                                 : mem.allocate(0, path_bytes, PAGE_READWRITE);
  if (!alloc_path)
    return Result<InjectionResult>::err(alloc_path.error());
  const std::uintptr_t remote_path = alloc_path.value();

  struct Guard
  {
    const RemoteMemory& mem;
    std::uintptr_t base;
    bool armed{true};
    ~Guard()
    {
      if (armed && base != 0)
        (void)mem.free(base);
    }
  } path_guard{mem, remote_path};

  if (auto w = mem.write(remote_path, path.c_str(), path_bytes); !w)
    return Result<InjectionResult>::err(w.error());

  // Host-owned slots (outlive the stub page). LdrLoadDll only; allocated
  // unconditionally so the request layout is uniform.
  auto alloc_slots = mem.requires_low_addresses()
                         ? mem.allocate_low(2 * sizeof(std::uint64_t), PAGE_READWRITE)
                         : mem.allocate(0, 2 * sizeof(std::uint64_t), PAGE_READWRITE);
  if (!alloc_slots)
    return Result<InjectionResult>::err(alloc_slots.error());
  const std::uintptr_t slots_base = alloc_slots.value();
  Guard slots_guard{mem, slots_base};
  const std::uintptr_t status_slot = slots_base;
  const std::uintptr_t result_slot = slots_base + sizeof(std::uint64_t);
  {
    const std::uint64_t zeros[2]{0, 0};
    if (auto w = mem.write(slots_base, zeros, sizeof(zeros)); !w)
      return Result<InjectionResult>::err(w.error());
  }

  const bool is_ldr = kind == LoaderKind::LdrLoadDll;
  // For LdrLoadDll the request's dwFlags field carries the wide length
  // (WCHAR count, excl. NUL); for LoadLibraryExW it carries load_flags.
  const std::uint32_t req_flags =
      is_ldr ? static_cast<std::uint32_t>(path.size()) : options.load_flags;

  remote::RemoteExecutor executor(process);
  auto outcome = executor.execute_injection(
      method, process.arch(), options,
      [is_ldr](auto& cc) {
        using Traits = typename std::decay_t<decltype(cc)>::TraitsType;
        if (is_ldr)
          (void)cc.template emit_module<codegen::LdrLoadDllModule<Traits>>();
        else
          (void)cc.template emit_module<codegen::LoadLibraryExModule<Traits>>();
      },
      [&, req_flags, status_slot, result_slot, is_ldr](const remote::RemoteExecutor::DeployInfo& info)
          -> Result<std::pair<std::uint64_t, std::uint64_t>> {
        const char* sym = is_ldr ? "LdrLoadDll" : "LoadLibraryExW";
        const std::uint64_t routine = info.symbol_address(sym);
        const std::uint64_t request_addr = info.symbol_address("LoaderRequest");
        if (routine == 0 || request_addr == 0)
          return Result<std::pair<std::uint64_t, std::uint64_t>>::err(ErrorCode::InternalError,
                                                                       "loader symbol not emitted");
        auto fill = [&](auto& req) -> bool {
          using ReqPtr = typename std::decay_t<decltype(req)>::Ptr;
          req.dwFlags = req_flags;
          req.path_ptr = static_cast<ReqPtr>(remote_path);
          req.status_slot = is_ldr ? static_cast<ReqPtr>(status_slot) : ReqPtr{0};
          req.result_slot = is_ldr ? static_cast<ReqPtr>(result_slot) : ReqPtr{0};
          return true;
        };
        bool ok = false;
        if (process.arch() == Arch::X64)
        {
          codegen::LoaderRequest<codegen::TraitsX64> req{};
          ok = fill(req);
          if (ok)
            ok = mem.write(static_cast<std::uintptr_t>(request_addr), &req, sizeof(req)).success();
        }
        else
        {
          codegen::LoaderRequest<codegen::TraitsX86> req{};
          ok = fill(req);
          if (ok)
            ok = mem.write(static_cast<std::uintptr_t>(request_addr), &req, sizeof(req)).success();
        }
        if (!ok)
          return Result<std::pair<std::uint64_t, std::uint64_t>>::err(ErrorCode::RemoteError,
                                                                      "LoaderRequest write failed");
        return Result<std::pair<std::uint64_t, std::uint64_t>>::ok({routine, request_addr});
      },
      is_ldr ? "LdrLoadDll" : "LoadLibraryExW");
  if (!outcome)
  {
    // On timeout the remote thread may still reference the path/slots; leak
    // them (same discipline as the stub region in remote/engine.cpp).
    if (outcome.error().code == ErrorCode::Timeout)
    {
      path_guard.armed = false;
      slots_guard.armed = false;
    }
    return Result<InjectionResult>::err(outcome.error());
  }

  InjectionResult result{};
  result.stage = MapStage::None;  // loader variants have no ManualMap stages
  result.timed_out = outcome.value().timed_out;
  result.remote_alloc_base = remote_path;
  result.remote_alloc_size = path_bytes;

  if (!is_ldr)
  {
    result.image_base_or_module = outcome.value().result;
    result.module_result = static_cast<std::int64_t>(outcome.value().result);
    result.win32_error = outcome.value().win32_error;
    if (outcome.value().result == 0)
    {
      Error e{};
      e.code = ErrorCode::RemoteError;
      e.message = "LoadLibraryExW returned NULL";
      e.win32_error = outcome.value().win32_error;
      return Result<InjectionResult>::err(e);
    }
    path_guard.armed = false;
    (void)mem.free(remote_path);
    slots_guard.armed = false;
    (void)mem.free(slots_base);
    return Result<InjectionResult>::ok(result);
  }

  // LdrLoadDll: success is NTSTATUS == 0; base comes from result_slot.
  std::int32_t nt_status = 0;
  std::uint64_t base = 0;
  (void)mem.read(status_slot, &nt_status, sizeof(nt_status));
  (void)mem.read(result_slot, &base, sizeof(base));
  result.win32_error = outcome.value().win32_error;
  if (nt_status != 0 || base == 0)
  {
    Error e{};
    e.code = ErrorCode::RemoteError;
    e.message = "LdrLoadDll failed";
    e.nt_status = nt_status;
    e.win32_error = outcome.value().win32_error;
    return Result<InjectionResult>::err(e);
  }
  result.image_base_or_module = base;
  result.module_result = static_cast<std::int64_t>(base);
  path_guard.armed = false;
  (void)mem.free(remote_path);
  slots_guard.armed = false;
  (void)mem.free(slots_base);
  return Result<InjectionResult>::ok(result);
}

}  // namespace detail

// ---------------------------------------------------------------------------
// ManualMap (detail::inject_manual_map, declared in vein.hpp)
// ---------------------------------------------------------------------------
namespace detail
{

auto inject_manual_map(Process& process, const Image& image, remote::ExecutionMethod method,
                       const Options& options) -> Result<InjectionResult>
{
  if (!image.is_dll())
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "image is not a DLL");

  RemoteMemory mem(process);
  const std::uint64_t size_of_image = image.size_of_image();
  if (size_of_image == 0)
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "SizeOfImage is zero");
  if (size_of_image > (64ull << 20))
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "SizeOfImage too large");

  const std::uint64_t shift = rounded_image_shift(options.image_shift);
  if (shift > std::numeric_limits<std::uint64_t>::max() - size_of_image)
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument, "image_shift + SizeOfImage overflows");
  const std::uint64_t total_size = shift + size_of_image;

  RemoteAllocKind alloc_kind = RemoteAllocKind::PrivateAllocation;
  std::uintptr_t alloc_base = 0;
  std::uintptr_t image_base = 0;

  // Section mapping default for file-backed images with no shift: map a
  // SEC_IMAGE view into the target. Any failure falls back to allocate+copy.
  if (shift == 0)
  {
    std::uintptr_t view_base = 0;
    if (try_section_view(image, process, mem, static_cast<std::size_t>(size_of_image), view_base))
    {
      alloc_kind = RemoteAllocKind::SectionView;
      alloc_base = view_base;
      image_base = view_base;
    }
  }
  if (alloc_base == 0)
  {
    // RWX for staging: in-target TLS callbacks and DllMain execute from the
    // mapped image before the host flips sections to their loader protections
    // (post-stub Protect below). RW alone faults DEP on the entry point.
    auto alloc = mem.requires_low_addresses()
                     ? mem.allocate_low(static_cast<std::size_t>(total_size), PAGE_EXECUTE_READWRITE)
                     : mem.allocate(0, static_cast<std::size_t>(total_size), PAGE_EXECUTE_READWRITE);
    if (!alloc)
      return Result<InjectionResult>::err(alloc.error());
    alloc_base = alloc.value();
    alloc_kind = RemoteAllocKind::PrivateAllocation;
    image_base = alloc_base + static_cast<std::uintptr_t>(shift);
  }

  auto release_alloc = [&]() {
    if (alloc_base == 0)
      return;
    if (alloc_kind == RemoteAllocKind::SectionView)
      (void)mem.unmap_view(alloc_base);
    else
      (void)mem.free(alloc_base);
  };

  auto fail = [&](Error error, MapStage stage) -> Result<InjectionResult> {
    release_alloc();
    Error e = error;
    if (e.stage == MapStage::None)
      e.stage = stage;
    return Result<InjectionResult>::err(e);
  };

  if (process.arch() == Arch::X86 &&
      (image_base > 0xFFFFFFFFull ||
       static_cast<std::uint64_t>(image_base) + size_of_image > 0x100000000ull))
    return fail(Error{ErrorCode::RemoteAddressOutOfRange, "image base exceeds x86 address space"}, MapStage::Map);

  // Apply the host-side stages: for a section view, patch the mapped view in
  // place through RemoteMemory; for a private allocation, patch a local
  // mapped-image buffer and then ship it in one write.
  std::uint64_t cookie_va = 0;
  if (alloc_kind == RemoteAllocKind::SectionView)
  {
    const std::uintptr_t base_capture = image_base;
    auto write_remote = [&mem, base_capture](std::uint64_t rva, const void* data,
                                             std::size_t size) -> Result<void> {
      const std::uint64_t addr = static_cast<std::uint64_t>(base_capture) + rva;
      if (addr > std::numeric_limits<std::uintptr_t>::max())
        return Result<void>::err(ErrorCode::OutOfBounds, "mapped patch RVA out of range");
      return mem.write(static_cast<std::uintptr_t>(addr), data, size);
    };
    if (auto prep = prepare_mapped_image(image, image_base, write_remote, cookie_va); !prep)
      return fail(prep.error(), MapStage::Reloc);
  }
  else
  {
    // Local MAPPED-image buffer: SizeOfImage bytes, headers at 0 and each
    // section's raw data at its VirtualAddress. prepare_mapped_image patches
    // this buffer in mapped coordinates (RVA == offset) while reading source
    // values from the file image; the staging write then ships it verbatim.
    std::vector<std::uint8_t> buffer(static_cast<std::size_t>(size_of_image), 0);
    {
      const std::uint64_t header_bytes = align_up64(image.size_of_headers(), 0x1000);
      const std::uint64_t copy_len = std::min<std::uint64_t>({header_bytes, image.bytes().size(), size_of_image});
      if (copy_len > 0)
        std::memcpy(buffer.data(), image.bytes().data(), static_cast<std::size_t>(copy_len));
      for (const auto& sec : image.sections())
      {
        if (sec.raw_size == 0 || sec.raw_ptr + sec.raw_size > image.bytes().size())
          continue;
        if (sec.virtual_address + sec.raw_size > size_of_image)
          continue;
        std::memcpy(buffer.data() + sec.virtual_address, image.bytes().data() + sec.raw_ptr,
                    static_cast<std::size_t>(sec.raw_size));
      }
    }
    auto write_buffer = [&buffer](std::uint64_t rva, const void* data, std::size_t size) -> Result<void> {
      if (rva > buffer.size() || size > buffer.size() - static_cast<std::size_t>(rva))
        return Result<void>::err(ErrorCode::InvalidImage, "mapped patch out of range");
      std::memcpy(buffer.data() + rva, data, size);
      return Result<void>::ok();
    };
    if (auto prep = prepare_mapped_image(image, image_base, write_buffer, cookie_va); !prep)
      return fail(prep.error(), MapStage::Reloc);
    if (auto w = mem.write(image_base, buffer.data(), buffer.size()); !w)
      return fail(w.error(), MapStage::Map);
  }

  // (Protect stage happens AFTER the stub runs: IAT must stay writable.
  //  See the protect block below the engine call.)

  // Build the request block and run the in-target tail.
  const auto imports = image.directory(1);
  const auto delay = image.directory(13);
  const auto exception = image.directory(3);
  const auto tls_dir = image.directory(9);

  // Per-run result slot (owned by the host, lives in the target past the
  // stub's own lifetime): the shellcode writes DllMain's BOOL here so the
  // host can read it back after the engine returns (the stub page itself is
  // freed by the engine before control returns here).
  auto slot_alloc = mem.requires_low_addresses()
                        ? mem.allocate_low(sizeof(std::uint64_t), PAGE_READWRITE)
                        : mem.allocate(0, sizeof(std::uint64_t), PAGE_READWRITE);
  if (!slot_alloc)
    return fail(slot_alloc.error(), MapStage::DllMain);
  const std::uintptr_t result_slot = slot_alloc.value();
  {
    std::uint64_t zero{};
    if (auto w = mem.write(result_slot, &zero, sizeof(zero)); !w)
    {
      (void)mem.free(result_slot);
      return fail(w.error(), MapStage::DllMain);
    }
  }

  // Entry sanity: when an entry RVA is present, the mapped byte there must
  // be readable host-side before any target thread runs it implicitly.
  if (image.entry_point_rva() != 0)
  {
    std::uint8_t probe{};
    const std::uintptr_t probe_addr = image_base + image.entry_point_rva();
    if (auto r = mem.read(probe_addr, &probe, 1); !r)
    {
      (void)mem.free(result_slot);
      return fail(r.error(), MapStage::Map);
    }
  }

  remote::RemoteExecutor executor(process);
  std::uint64_t dllmain_result_value = 0;
  auto outcome = executor.execute_injection(
      method, process.arch(), options,
      [](auto& cc) {
        using Traits = typename std::decay_t<decltype(cc)>::TraitsType;
        (void)cc.template emit_module<codegen::ManualMapModule<Traits>>();
      },
      [&, image_base, result_slot](const remote::RemoteExecutor::DeployInfo& info)
          -> Result<std::pair<std::uint64_t, std::uint64_t>> {
        const std::uint64_t routine = info.symbol_address("ManualMap");
        const std::uint64_t request_addr = info.symbol_address("ManualMapRequest");
        if (routine == 0 || request_addr == 0)
          return Result<std::pair<std::uint64_t, std::uint64_t>>::err(
              ErrorCode::InternalError, "ManualMap or ManualMapRequest symbol not emitted");

        const std::uint64_t delta = image_base - image.image_base();
        const std::uint64_t nt_status_addr = info.context_address + (process.arch() == Arch::X64 ? 0x38 : 0x24);

        auto fill = [&](auto& req) -> bool {
          using ReqPtr = typename std::decay_t<decltype(req)>::Ptr;
          req.image_base = static_cast<ReqPtr>(image_base);
          req.delta = static_cast<ReqPtr>(delta);
          req.image_size = size_of_image;
          req.reloc_rva = 0;
          req.reloc_size = 0;
          req.import_rva = imports.valid() ? imports.rva : 0;
          req.import_size = imports.valid() ? imports.size : 0;
          req.delay_rva = delay.valid() ? delay.rva : 0;
          req.delay_size = delay.valid() ? delay.size : 0;
          req.exception_rva = exception.valid() ? exception.rva : 0;
          req.exception_size = exception.valid() ? exception.size : 0;
          req.tls_rva = tls_dir.valid() ? tls_dir.rva : 0;
          req.tls_size = tls_dir.valid() ? tls_dir.size : 0;
          req.cookie_va = static_cast<ReqPtr>(cookie_va);
          req.entry_rva_or_abs = static_cast<ReqPtr>(image.entry_point_rva());

          req.reserved = static_cast<ReqPtr>(options.dllmain_reserved);
          req.context_ptr = static_cast<ReqPtr>(info.context_address);
          req.dllmain_result = static_cast<ReqPtr>(result_slot);
          req.status_slot = static_cast<ReqPtr>(nt_status_addr);
          return true;
        };

        bool ok = false;
        if (process.arch() == Arch::X64)
        {
          codegen::ManualMapRequest<codegen::TraitsX64> req{};
          ok = fill(req);
          if (ok)
            ok = mem.write(static_cast<std::uintptr_t>(request_addr), &req, sizeof(req)).success();
        }
        else
        {
          codegen::ManualMapRequest<codegen::TraitsX86> req{};
          ok = fill(req);
          if (ok)
            ok = mem.write(static_cast<std::uintptr_t>(request_addr), &req, sizeof(req)).success();
        }
        if (!ok)
          return Result<std::pair<std::uint64_t, std::uint64_t>>::err(ErrorCode::RemoteError,
                                                                      "ManualMapRequest write failed");
        return Result<std::pair<std::uint64_t, std::uint64_t>>::ok({routine, request_addr});
      },
      "ManualMap");
  if (!outcome)
  {
    Error e = outcome.error();
    if (e.stage == MapStage::None)
      e.stage = MapStage::Map;
    // On timeout the stub may still reference the mapped image/slot; leak
    // them (same discipline as the stub region in remote/engine.cpp).
    if (e.code != ErrorCode::Timeout)
    {
      (void)mem.free(result_slot);
      release_alloc();
    }
    return Result<InjectionResult>::err(e);
  }

  if (outcome.value().result == 0)
  {
    const MapStage failed_stage = to_map_stage(outcome.value().stage);
    Error e{};
    e.code = ErrorCode::RemoteError;
    e.message = std::string("ManualMap failed at stage ") + map_stage_name(failed_stage);
    e.nt_status = outcome.value().nt_status;
    e.win32_error = outcome.value().win32_error;
    e.stage = failed_stage;
    (void)mem.free(result_slot);
    release_alloc();
    return Result<InjectionResult>::err(e);
  }

  // Read back DllMain's BOOL from the host-owned result slot (the shellcode
  // wrote it through req.dllmain_result; the slot outlives the stub page).
  {
    std::uint64_t slot_value{};
    if (auto r = mem.read(result_slot, &slot_value, sizeof(slot_value)); r)
      dllmain_result_value = slot_value;
  }
  (void)mem.free(result_slot);

  // Protect stage (host-side): after Imports/TLS/DllMain have run, flip
  // each section + the header page to its loader protection. Protecting any
  // earlier would break the import walk (the IAT lives in a RW-by-
  // characteristics section), so this runs last, before returning with the
  // image resident. First make the whole image range PAGE_READONLY so gaps
  // and headers are never left RWX, then apply per-section protections.
  {
    const std::uint32_t page = 0x1000;
    if (auto pr = mem.protect(image_base, static_cast<std::size_t>(size_of_image), PAGE_READONLY); !pr)
      return fail(pr.error(), MapStage::Protect);
    for (const auto& sec : image.sections())
    {
      const std::uint64_t span = sec.virtual_size != 0 ? sec.virtual_size : sec.raw_size;
      if (span == 0)
        continue;
      const std::uint64_t start = static_cast<std::uint64_t>(sec.virtual_address) & ~(page - 1ull);
      const std::uint64_t end =
          align_up64(static_cast<std::uint64_t>(sec.virtual_address) + span, page);
      if (end <= start)
        continue;
      const std::uintptr_t addr = image_base + start;
      const std::size_t size = static_cast<std::size_t>(end - start);
      if (auto pr = mem.protect(addr, size, section_protect(sec.characteristics)); !pr)
        return fail(pr.error(), MapStage::Protect);
    }
    // Shifted-private allocations have a prefix outside the image; lock it
    // down so no staging RWX remains.
    if (shift != 0)
    {
      if (auto pr = mem.protect(alloc_base, static_cast<std::size_t>(shift), PAGE_NOACCESS); !pr)
        return fail(pr.error(), MapStage::Protect);
    }
  }

  // M9.5 Cleanup stage (host-side): scrub selected data directories now that
  // the image is protected and loader work is done. DllMain already ran, so
  // on failure we do NOT tear the image down (the target may hold pointers
  // into it); report the Cleanup error explicitly and leave it resident.
  if (auto cl = clean_data_directories(image, mem, image_base); !cl)
  {
    Error e = cl.error();
    if (e.stage == MapStage::None)
      e.stage = MapStage::Cleanup;
    return Result<InjectionResult>::err(e);
  }

  InjectionResult result{};
  result.image_base_or_module = outcome.value().result;
  result.win32_error = outcome.value().win32_error;
  result.stage = to_map_stage(outcome.value().stage);
  result.timed_out = outcome.value().timed_out;
  result.remote_alloc_base = alloc_base;
  result.remote_alloc_size = static_cast<std::size_t>(total_size);
  result.remote_alloc_kind = alloc_kind;
  result.module_result = static_cast<std::int64_t>(dllmain_result_value);
  return Result<InjectionResult>::ok(result);
}

}  // namespace detail

}  // namespace vein
