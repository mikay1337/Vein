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
#include <string>
#include <vector>

#include "pe/pe.hpp"
#include "vein/codegen/loader_types.hpp"
#include "vein/codegen/manual_map_modules.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/core/result.hpp"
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

// RVA -> offset in the MAPPED image buffer used by prepare_mapped_image.
// The buffer handed to it is a SizeOfImage-sized mapped copy (headers at 0,
// section raw data at each section's VirtualAddress -- see the staging
// writes in inject_manual_map), so RVA == offset here. Using file offsets
// against this buffer patched the wrong bytes remotely (e.g. TLS directory
// normalization never reached base+tls_rva, breaking the in-target walk).
auto rva_to_mapped_offset(const Image& image, std::uint32_t rva) -> std::uint64_t
{
  (void)image;
  return static_cast<std::uint64_t>(rva);
}

template <class T>
auto read_at(const Image& image, std::uint64_t offset) -> T
{
  T value{};
  if (offset + sizeof(T) <= image.bytes().size())
    std::memcpy(&value, image.bytes().data() + offset, sizeof(T));
  return value;
}

template <class T>
auto write_at(std::vector<std::uint8_t>& buffer, std::uint64_t offset, const T& value) -> bool
{
  if (offset + sizeof(T) > buffer.size())
    return false;
  std::memcpy(buffer.data() + offset, &value, sizeof(T));
  return true;
}

// Applies the host-side stages to a local image buffer: relocations,
// security cookie, TLS/delay-import VA normalization. `map_base` is the
// remote allocation the buffer will be written to.
auto prepare_mapped_image(const Image& image, std::uint64_t map_base, std::vector<std::uint8_t>& buffer,
                          std::uint64_t& cookie_va_out) -> Result<void>
{
  const std::uint64_t preferred = image.image_base();
  const std::int64_t delta = static_cast<std::int64_t>(map_base) - static_cast<std::int64_t>(preferred);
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
        const std::uint64_t mapped_patch_off = rva_to_mapped_offset(image, static_cast<std::uint32_t>(patch_rva));
        if (image.arch() == Arch::X64 && type == 10)  // DIR64
        {
          auto value = read_at<std::uint64_t>(image, patch_off);
          value = static_cast<std::uint64_t>(static_cast<std::int64_t>(value) + delta);
          if (!write_at(buffer, mapped_patch_off, value))
            return Result<void>::err(ErrorCode::InvalidImage, "relocation patch out of range");
        }
        else if (image.arch() == Arch::X86 && type == 3)  // HIGHLOW
        {
          auto value = read_at<std::uint32_t>(image, patch_off);
          value = static_cast<std::uint32_t>(static_cast<std::int64_t>(value) + delta);
          if (!write_at(buffer, mapped_patch_off, value))
            return Result<void>::err(ErrorCode::InvalidImage, "relocation patch out of range");
        }
      }
      cursor += block_size;
    }
    if (cursor < end)
      return Result<void>::err(ErrorCode::InvalidImage, "malformed base relocation directory");
  }

  // --- Security cookie (local buffer, realigned value) ---
  const auto load_cfg_dir = image.directory(10);
  if (load_cfg_dir.valid())
  {
    const std::uint64_t lc_off = rva_to_offset(image, load_cfg_dir.rva);
    const std::uint64_t lc_mapped_off = rva_to_mapped_offset(image, load_cfg_dir.rva);
    if (image.arch() == Arch::X64)
    {
      const auto cookie_field = read_at<std::uint64_t>(image, lc_off + 88);
      if (cookie_field != 0)
      {
        const std::uint64_t va = cookie_field + static_cast<std::uint64_t>(delta);
        cookie_va_out = va;
        const std::uint64_t cookie_off = rva_to_mapped_offset(image, static_cast<std::uint32_t>(va - map_base));
        // Tick-seeded xorshift (same scheme for both widths; value differs).
        std::uint64_t seed = static_cast<std::uint64_t>(::GetTickCount64()) ^ va ^ 0x9E3779B97F4A7C15ull;
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed &= ~0xFFFFull;
        if (!write_at(buffer, cookie_off, seed))
          return Result<void>::err(ErrorCode::InvalidImage, "security cookie out of range");
        // Store the mapped VA in the load-config copy (loader semantics).
        (void)write_at(buffer, lc_mapped_off + 88, va);
      }
    }
    else if (image.arch() == Arch::X86)
    {
      const auto cookie_field = read_at<std::uint32_t>(image, lc_off + 60);
      if (cookie_field != 0)
      {
        const std::uint32_t va = static_cast<std::uint32_t>(cookie_field + static_cast<std::uint64_t>(delta));
        cookie_va_out = va;
        const std::uint64_t cookie_off = rva_to_mapped_offset(image, va - static_cast<std::uint32_t>(map_base));
        std::uint32_t seed = static_cast<std::uint32_t>(::GetTickCount64()) ^ va ^ 0x9E3779B9u;
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed &= ~0xFFFFu;
        if (!write_at(buffer, cookie_off, seed))
          return Result<void>::err(ErrorCode::InvalidImage, "security cookie out of range");
        (void)write_at(buffer, lc_mapped_off + 60, va);
      }
    }
  }

  // --- Delay-import descriptors: VA-based -> RVA-based ---
  const auto delay = image.directory(13);
  if (delay.valid())
  {
    std::uint64_t cursor = rva_to_offset(image, delay.rva);
    const std::uint64_t mapped_cursor = rva_to_mapped_offset(image, delay.rva);
    const std::uint64_t end = cursor + delay.size;
    std::uint64_t mapped_at = mapped_cursor;
    while (cursor + 32 <= end && cursor + 32 <= image.bytes().size())
    {
      auto attrs = read_at<std::uint32_t>(image, cursor);
      auto name = read_at<std::uint32_t>(image, cursor + 4);
      if (name == 0)
        break;
      if ((attrs & 1u) == 0)  // VA-based
      {
        auto fix = [&](std::uint32_t field_off) -> bool {
          const auto va = read_at<std::uint32_t>(image, cursor + field_off);
          if (va == 0)
            return true;
          const std::uint64_t rva = static_cast<std::uint64_t>(va) - preferred;
          return write_at(buffer, mapped_at + field_off, static_cast<std::uint32_t>(rva));
        };
        if (!fix(4) || !fix(12) || !fix(16))
          return Result<void>::err(ErrorCode::InvalidImage, "delay import descriptor out of range");
        attrs |= 1u;
        (void)write_at(buffer, mapped_at, attrs);
      }
      cursor += 32;
      mapped_at += 32;
    }
  }

  // --- TLS directory: VAs -> absolute mapped VAs, callbacks relocated ---
  const auto tls = image.directory(9);
  if (tls.valid())
  {
    const std::uint64_t tls_off = rva_to_offset(image, tls.rva);
    const std::uint64_t tls_mapped_off = rva_to_mapped_offset(image, tls.rva);
    auto fix_va = [&](std::uint64_t field_off, bool is64) -> Result<void> {
      if (is64)
      {
        const auto va = read_at<std::uint64_t>(image, tls_off + field_off);
        if (va != 0)
        {
          const std::uint64_t mapped = va + static_cast<std::uint64_t>(delta);
          if (!write_at(buffer, tls_mapped_off + field_off, mapped))
            return Result<void>::err(ErrorCode::InvalidImage, "TLS directory out of range");
        }
      }
      else
      {
        const auto va = read_at<std::uint32_t>(image, tls_off + field_off);
        if (va != 0)
        {
          const std::uint32_t mapped = static_cast<std::uint32_t>(va + static_cast<std::uint64_t>(delta));
          if (!write_at(buffer, tls_mapped_off + field_off, mapped))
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
    // pointers in `buffer`, so they are already mapped VAs here. Only the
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

  // RWX for staging: in-target TLS callbacks and DllMain execute from the
  // mapped image before the host flips sections to their loader protections
  // (post-stub Protect below). RW alone faults DEP on the entry point.
  auto alloc = mem.requires_low_addresses()
                   ? mem.allocate_low(static_cast<std::size_t>(size_of_image), PAGE_EXECUTE_READWRITE)
                   : mem.allocate(0, static_cast<std::size_t>(size_of_image), PAGE_EXECUTE_READWRITE);
  if (!alloc)
    return Result<InjectionResult>::err(alloc.error());
  const std::uintptr_t map_base = alloc.value();

  auto fail = [&](Error error, MapStage stage) -> Result<InjectionResult> {
    (void)mem.free(map_base);
    Error e = error;
    if (e.stage == MapStage::None)
      e.stage = stage;
    return Result<InjectionResult>::err(e);
  };

  // Local MAPPED-image buffer: SizeOfImage bytes, headers at 0 and each
  // section's raw data at its VirtualAddress. prepare_mapped_image patches
  // this buffer in mapped coordinates (RVA == offset) while reading source
  // values from the file image; the staging write then ships it verbatim.
  // (The previous file-layout buffer made every patch land at the wrong
  // remote RVA -- TLS normalization and relocations never reached the
  // mapped image, corrupting the heap via a garbage template size.)
  if (size_of_image > (64ull << 20))
    return fail(Error{ErrorCode::InvalidImage, "SizeOfImage too large"}, MapStage::Reloc);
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
  std::uint64_t cookie_va = 0;
  if (auto prep = prepare_mapped_image(image, map_base, buffer, cookie_va); !prep)
    return fail(prep.error(), MapStage::Reloc);

  if (auto w = mem.write(map_base, buffer.data(), buffer.size()); !w)
    return fail(w.error(), MapStage::Map);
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
    const std::uintptr_t probe_addr = map_base + image.entry_point_rva();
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
      [&, map_base, result_slot](const remote::RemoteExecutor::DeployInfo& info)
          -> Result<std::pair<std::uint64_t, std::uint64_t>> {
        const std::uint64_t routine = info.symbol_address("ManualMap");
        const std::uint64_t request_addr = info.symbol_address("ManualMapRequest");
        if (routine == 0 || request_addr == 0)
          return Result<std::pair<std::uint64_t, std::uint64_t>>::err(
              ErrorCode::InternalError, "ManualMap or ManualMapRequest symbol not emitted");

        const std::uint64_t delta = map_base - image.image_base();
        const std::uint64_t nt_status_addr = info.context_address + (process.arch() == Arch::X64 ? 0x38 : 0x24);

        auto fill = [&](auto& req) -> bool {
          using ReqPtr = typename std::decay_t<decltype(req)>::Ptr;
          req.image_base = static_cast<ReqPtr>(map_base);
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
      (void)mem.free(map_base);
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
    (void)mem.free(map_base);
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
  // image resident.
  {
    const std::uint32_t page = 0x1000;
    if (auto pr = mem.protect(map_base, page, PAGE_READONLY); !pr)
      return fail(pr.error(), MapStage::Protect);
    for (const auto& sec : image.sections())
    {
      const std::uint64_t span = sec.virtual_size != 0 ? sec.virtual_size : sec.raw_size;
      if (span == 0)
        continue;
      const std::uintptr_t addr = map_base + align_up64(sec.virtual_address, page);
      const std::size_t size = static_cast<std::size_t>(align_up64(span, page));
      if (auto pr = mem.protect(addr, size, section_protect(sec.characteristics)); !pr)
        return fail(pr.error(), MapStage::Protect);
    }
  }

  InjectionResult result{};
  result.image_base_or_module = outcome.value().result;
  result.win32_error = outcome.value().win32_error;
  result.stage = to_map_stage(outcome.value().stage);
  result.timed_out = outcome.value().timed_out;
  result.remote_alloc_base = map_base;
  result.remote_alloc_size = static_cast<std::size_t>(size_of_image);
  result.module_result = static_cast<std::int64_t>(dllmain_result_value);
  return Result<InjectionResult>::ok(result);
}

}  // namespace detail

}  // namespace vein
