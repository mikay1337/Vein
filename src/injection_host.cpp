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
// buffer and the in-target LoadLibraryExW resolver module is executed with
// kernel32!LoadLibraryExW(path, NULL, options.load_flags). Its request block
// (loader_types.hpp) lives in the stub data page.
//
// Loader variant (PRD FR-12, M7): LdrLoadDll shares the same request block;
// the wide path + result/status slots live in host-owned remote allocations
// that outlive the stub page, mirroring the ManualMap result-slot
// discipline.

#include <Windows.h>
#include <bcrypt.h>

#include <cstdint>
#include <cstring>
#include <format>
#include <limits>
#include <print>
#include <string>
#include <vector>

#include "vein/codegen/loader_types.hpp"
#include "vein/codegen/mm_module/release_tls_module.hpp"
#include "vein/codegen/mm_module/unload_module.hpp"
#include "vein/codegen/manual_map_modules.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/core/result.hpp"
#include "vein/loadedr/ntdll_symbols.hpp"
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

// ----- M9.6 loader-owned TLS helpers ---------------------------------------
// Exact-build fallback table. Primary resolution is PDB-based
// (vein::loadedr::resolve_ntdll_tls_symbols); this table only covers hosts
// with no symbol access (offline machine, no PDB cache) and was verified in
// the M9.6 spike. The in-target gate still validates the prologue bytes, so a
// stale/wrong RVA here can never be executed.
struct LoaderTlsBuild
{
  Arch arch;
  std::uint32_t time_date_stamp;
  std::uint32_t size_of_image;
  std::uint16_t machine;
  std::uint32_t handle_tls_rva;
  const char* prologue_hex;    // first 8 bytes of LdrpHandleTlsData
  std::uint32_t tls_list_rva;  // &LdrpTlsList (LDRP_TLS_ENTRY list head)
};

// x64: ntdll 10.0.26100-class build verified in the M9.6 spike.
// x86: ntdll WOW64 build verified in the M9.6 spike.
static constexpr LoaderTlsBuild kLoaderTlsBuilds[] = {
    {Arch::X64, 0xA2B84216u, 0x26C000u, 0x8664u, 0x64070u, "4c8bdc49895b1049", 0x1D1938u},
    {Arch::X86, 0x177828DEu, 0x1C4000u, 0x014Cu, 0x36873u, "6a7068202a3a4be8", 0x13B394u},
};

// Builds the little-endian uint64 whose byte sequence is the given 16-char
// lowercase hex string (first hex pair = byte at the lowest address).
auto parse_hex8(const char* hex) -> std::uint64_t
{
  std::uint64_t out = 0;
  for (int i = 8; i > 0; --i)
  {
    auto nibble_of = [](char c) -> std::uint32_t {
      if (c >= '0' && c <= '9')
        return static_cast<std::uint32_t>(c - '0');
      if (c >= 'a' && c <= 'f')
        return static_cast<std::uint32_t>(c - 'a' + 10);
      return static_cast<std::uint32_t>(c - 'A' + 10);
    };
    const std::uint32_t hi = nibble_of(hex[(i - 1) * 2]);
    const std::uint32_t lo = nibble_of(hex[(i - 1) * 2 + 1]);
    out = (out << 8) | ((hi << 4) | lo);
  }
  return out;
}

// Reads a NUL-terminated (or at most max_chars) UTF-16 module name from a
// remote UNICODE_STRING at `unicode_addr` into an ASCII lowercase buffer.
auto read_base_module_name(const RemoteMemory& mem, std::uintptr_t unicode_addr, std::uint32_t name_field_off,
                           char* out, std::size_t cap) -> bool
{
  std::uint16_t len = 0;
  std::uintptr_t buffer = 0;
  if (auto r = mem.read(unicode_addr + name_field_off, &len, sizeof(len)); !r)
    return false;
  if (len == 0 || len > 512)
    return false;
  if (auto r = mem.read(unicode_addr + name_field_off + sizeof(void*), &buffer, sizeof(buffer)); !r)
    return false;
  if (len == 0 || buffer == 0)
    return false;
  const std::size_t chars = std::min<std::size_t>(len / 2, cap - 1);
  std::vector<wchar_t> wide(chars);
  if (auto r = mem.read(buffer, wide.data(), chars * sizeof(wchar_t)); !r)
    return false;
  for (std::size_t i = 0; i < chars; ++i)
  {
    wchar_t c = wide[i];
    if (c == L'\0')
      break;
    if (c >= L'A' && c <= L'Z')
      c = static_cast<wchar_t>(c - L'A' + L'a');
    out[i] = static_cast<char>(c & 0xFF);
  }
  out[chars] = '\0';
  return true;
}

// Reads the target ntdll base + identity + handle-tls RVA/prologue using the
// target PEB and remote memory; validates the exact-build gate. Works for
// x64 host->x64 target, x64 host->x86 target (WOW64 PEB32) and x86 host->x86
// target. x86 host->x64 target cannot address the 64-bit PEB and returns false
// (manual TLS fallback). Symbol RVAs come from the target's own PDB when it
// can be located; otherwise the exact-build table is used.
struct LoaderTlsProbe
{
  std::uintptr_t ntdll_base{0};
  std::uint64_t ntdll_size{0};
  std::uintptr_t handle_tls{0};
  std::uint64_t handle_prologue{0};
  std::uintptr_t tls_list{0};
  // M9 C2: shared gate. `rollback_available` is true only when the resolver
  // produced handle + list + releaser from one PDB, both prologues were read
  // back from the target, and the releaser's live prologue matches.
  bool rollback_available{false};
  std::uintptr_t release_tls{0};
  std::uint64_t release_prologue{0};
  std::uint32_t handle_tls_rva{0};
  std::uint32_t release_tls_rva{0};
};

auto probe_loader_tls(Process& process, const RemoteMemory& mem) -> LoaderTlsProbe
{
  LoaderTlsProbe result{};
  if (process.arch() == Arch::X64 && sizeof(void*) == sizeof(std::uint32_t))

    return result;  // x86 host cannot read 64-bit target addresses

  const auto& ntdll = nt::get_ntdll();
  if (ntdll.query_information_process == nullptr)
    return result;

  // PEB address: PBI (class 0). For x64 host->x86 target (WOW64) PBI returns
  // the 64-bit PEB, so use ProcessWow64Information (class 26) for the PEB32.
  // For x86 host->x86 target, PBI is 24 bytes and PebBaseAddress sits at +4.
  std::uintptr_t peb = 0;
  const bool target_x86 = process.arch() == Arch::X86;
  if (target_x86 && sizeof(void*) == sizeof(std::uint64_t))
  {
    std::uint64_t wow_peb = 0;
    ULONG ret = 0;
    if (!nt::nt_success(ntdll.query_information_process(process.handle(), 26, &wow_peb, sizeof(wow_peb), &ret)) ||
        wow_peb == 0 || wow_peb > 0xFFFFFFFFull)
      return result;
    peb = static_cast<std::uintptr_t>(wow_peb);
  }
  else
  {
    std::uint8_t pbi[48]{};
    ULONG ret = 0;
    const ULONG len = sizeof(void*) == 8 ? 48 : 24;
    if (!nt::nt_success(ntdll.query_information_process(process.handle(), 0, pbi, len, &ret)))
      return result;
    peb = sizeof(void*) == 8 ? static_cast<std::uintptr_t>(*reinterpret_cast<std::uint64_t*>(pbi + 8))
                             : static_cast<std::uintptr_t>(*reinterpret_cast<std::uint32_t*>(pbi + 4));
  }
  if (peb == 0)
    return result;

  const bool is64 = process.arch() == Arch::X64;
  const std::uint32_t peb_ldr_off = is64 ? 0x18 : 0x0C;
  const std::uint32_t ldr_load_head = is64 ? 0x10 : 0x0C;
  // InLoadOrderLinks sit at entry+0, so the list link address IS the entry
  // address (no link-delta adjustment).
  const std::uint32_t dll_base_off = is64 ? 0x30 : 0x18;
  const std::uint32_t base_name_off = is64 ? 0x58 : 0x2C;
  const std::uint32_t max_nodes = 512;

  std::uintptr_t ldr = 0;
  {
    std::uint8_t buf[8]{};
    if (auto r = mem.read(peb + peb_ldr_off, buf, is64 ? 8 : 4); !r)
      return result;
    ldr = is64 ? static_cast<std::uintptr_t>(*reinterpret_cast<std::uint64_t*>(buf))
               : static_cast<std::uintptr_t>(*reinterpret_cast<std::uint32_t*>(buf));
  }
  if (ldr == 0)
    return result;

  const std::uintptr_t head = ldr + ldr_load_head;
  std::uintptr_t link = 0;
  {
    std::uint8_t buf[8]{};
    if (auto r = mem.read(head, buf, is64 ? 8 : 4); !r)
      return result;
    link = is64 ? static_cast<std::uintptr_t>(*reinterpret_cast<std::uint64_t*>(buf))
                : static_cast<std::uintptr_t>(*reinterpret_cast<std::uint32_t*>(buf));
  }
  std::uintptr_t ntdll_entry = 0;
  for (std::uint32_t i = 0; i < max_nodes && link != 0 && link != head; ++i)
  {
    const std::uintptr_t entry = link;  // InLoadOrder link at entry+0
    char name[96]{};
    if (read_base_module_name(mem, entry, base_name_off, name, sizeof(name)) && std::strcmp(name, "ntdll.dll") == 0)
    {
      ntdll_entry = entry;
      break;
    }
    std::uint8_t buf[8]{};
    if (auto r = mem.read(link, buf, is64 ? 8 : 4); !r)
      return result;
    link = is64 ? static_cast<std::uintptr_t>(*reinterpret_cast<std::uint64_t*>(buf))
                : static_cast<std::uintptr_t>(*reinterpret_cast<std::uint32_t*>(buf));
  }
  if (ntdll_entry == 0)
    return result;

  // Read ntdll PE headers: DOS e_lfanew, NT signature, FileHeader
  // (Machine@+4, TimeDateStamp@+8), OptionalHeader SizeOfImage.
  std::uintptr_t base = 0;
  {
    std::uint8_t buf[8]{};
    if (auto r = mem.read(ntdll_entry + dll_base_off, buf, is64 ? 8 : 4); !r)
      return result;
    base = is64 ? static_cast<std::uintptr_t>(*reinterpret_cast<std::uint64_t*>(buf))
                : static_cast<std::uintptr_t>(*reinterpret_cast<std::uint32_t*>(buf));
  }
  if (base == 0)
    return result;
  std::uint32_t e_lfanew = 0;
  if (auto r = mem.read(base + 0x3C, &e_lfanew, 4); !r)
    return result;
  if (e_lfanew == 0 || e_lfanew > 0x1000)
    return result;
  const std::uintptr_t nt = base + e_lfanew;
  std::uint8_t nt_hdr[0x98]{};
  if (auto r = mem.read(nt, nt_hdr, sizeof(nt_hdr)); !r)
    return result;
  if (nt_hdr[0] != 'P' || nt_hdr[1] != 'E' || nt_hdr[2] != 0 || nt_hdr[3] != 0)
    return result;
  const std::uint16_t machine = *reinterpret_cast<const std::uint16_t*>(nt_hdr + 4);
  const std::uint32_t time_date_stamp = *reinterpret_cast<const std::uint32_t*>(nt_hdr + 8);
  const std::uint16_t opt_magic = *reinterpret_cast<const std::uint16_t*>(nt_hdr + 24);
  const bool opt64 = opt_magic == 0x20B;
  // SizeOfImage is at OptionalHeader+0x38 for both PE32 and PE32+.
  const std::uint32_t ntdll_size = *reinterpret_cast<const std::uint32_t*>(nt_hdr + 24 + 0x38);
  if (!opt64 && machine != 0x014C)
    return result;

  // Primary: resolve the two internal symbols from the target's own PDB
  // (symbol server / local cache). This works on any build with a published
  // PDB, unlike the legacy exact-build table below which only covers the
  // builds we spiked. The same in-target gate still validates the prologue.
  {
    const auto resolved = loadedr::resolve_ntdll_tls_symbols(process, mem, base, ntdll_size);
    if (resolved.handle_tls_rva != 0 && resolved.tls_list_rva != 0 && resolved.handle_tls_rva < ntdll_size &&
        resolved.tls_list_rva < ntdll_size)
    {
      std::uintptr_t list_head = 0;
      if (auto r = mem.read(base + resolved.tls_list_rva, &list_head, is64 ? 8u : 4u); r && list_head != 0)
      {
        result.ntdll_base = base;
        result.ntdll_size = ntdll_size;
        result.handle_tls = base + resolved.handle_tls_rva;
        result.handle_prologue = resolved.handle_prologue;
        result.tls_list = base + resolved.tls_list_rva;
        // Shared gate: the releaser RVA came from the same PDB. Adoption only
        // needs the handler, but rollback additionally needs this verified.
        result.handle_tls_rva = resolved.handle_tls_rva;
        if (resolved.release_tls_rva != 0)
        {
          result.release_tls_rva = resolved.release_tls_rva;
          result.release_tls = base + resolved.release_tls_rva;
          result.release_prologue = resolved.release_prologue;
        }
        // The resolver already read both prologues back from the target; the
        // shared gate closes when either one is empty, so a matching releaser
        // prologue here is the last check before rollback is considered
        // possible (the actual rollback stub arrives in C3).
        if (loader_tls_gate_ready(resolved, ntdll_size))
        {
          std::uint64_t live = 0;
          if (auto rr = mem.read(result.release_tls, &live, sizeof(live)); rr)
            result.rollback_available = live == resolved.release_prologue;
        }
        return result;
      }
    }
  }

  // Legacy fallback: exact-build table (covers hosts with no symbol access).
  for (const auto& build : kLoaderTlsBuilds)
  {
    if (build.arch != process.arch())
      continue;
    if (build.time_date_stamp != time_date_stamp || build.size_of_image != ntdll_size || build.machine != machine)
      continue;
    if (build.handle_tls_rva >= ntdll_size)
      continue;
    std::uint64_t bytes = 0;
    if (auto r = mem.read(base + build.handle_tls_rva, &bytes, sizeof(bytes)); !r)
      continue;
    // x86 handlers start with a push-imm32 sequence whose immediate is
    // relocated in memory (on-disk != runtime), so only the first 4 bytes
    // are stable for validation; x64 uses RIP-relative code and the full
    // 8-byte prologue matches in memory.
    const std::uint64_t mask = process.arch() == Arch::X86 ? 0xFFFFFFFFull : ~0ull;
    if ((bytes & mask) != (parse_hex8(build.prologue_hex) & mask))
      continue;
    if (build.tls_list_rva >= ntdll_size)
      continue;
    // LdrpTlsList is a LIST_ENTRY head initialised by the loader; its Flink
    // is never null (it either points to itself or to a real TLS node). A null
    // Flink means the symbol table and the live module disagree: refuse.
    std::uintptr_t list_head = 0;
    if (auto r = mem.read(base + build.tls_list_rva, &list_head, is64 ? 8u : 4u); !r || list_head == 0)
      continue;
    result.ntdll_base = base;
    result.ntdll_size = ntdll_size;
    result.handle_tls = base + build.handle_tls_rva;
    result.handle_prologue = bytes;
    result.tls_list = base + build.tls_list_rva;
    return result;
  }
  return result;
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

auto choose_image_shift() -> Result<std::uint64_t>
{
  ULONG random_value = 0;
  const NTSTATUS status = ::BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&random_value), sizeof(random_value),
                                            BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (status < 0)
    return Result<std::uint64_t>::err(Error{ErrorCode::InternalError,
                                            "BCryptGenRandom failed while selecting ManualMap image shift",
                                            static_cast<std::int32_t>(status), 0});

  constexpr std::uint64_t kAllocGranularity = 0x10000ull;
  constexpr ULONG kShiftSlots = 256;  // 64 KiB..16 MiB, inclusive
  return Result<std::uint64_t>::ok((1ull + (random_value % kShiftSlots)) * kAllocGranularity);
}

// Tries to map the file image as a SEC_IMAGE section view into the target and
// flip the whole view to RWX for staging (the final protection pass restores
// per-section protections; no RWX is left behind). Returns false on any
// failure so the caller can transparently fall back to allocate+copy. The
// x86-host -> x64-target combination is deliberately excluded: the WOW64
// NtMapViewOfSection pointer-width path is not verified, so it uses the copy
// fallback per the M9 plan.
auto try_section_view(const Image& image, const Process& process, const RemoteMemory& mem, std::size_t size_of_image,
                      std::uintptr_t& out_base) -> bool
{
  if (image.source_path().empty())
    return false;
  if (sizeof(void*) == sizeof(std::uint32_t) && process.arch() == Arch::X64)
    return false;

  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.create_section == nullptr || ntdll.map_view_of_section == nullptr)
    return false;

  HANDLE file =
      ::CreateFileW(image.source_path().c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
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
auto clean_data_directories(const Image& image, const RemoteMemory& mem, std::uintptr_t image_base) -> Result<void>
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
  if (auto pr = mem.protect(static_cast<std::uintptr_t>(image_base + span_begin), span_size, PAGE_READWRITE); !pr)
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

  if (auto pr = mem.protect(static_cast<std::uintptr_t>(image_base + span_begin), span_size, PAGE_READONLY); !pr)
  {
    if (write_result)
      return Result<void>::err(pr.error());
  }
  return write_result;
}

// Arch-independent prefix of ManualMapUnloadState (manual_map_types.hpp): the
// host only reads these fields to decide whether a rollback run is needed.
struct UnloadHead
{
  std::uint32_t import_count;
  std::uint32_t import_overflow;
  std::uint32_t exception_added;
  std::uint32_t status;
};
static_assert(sizeof(UnloadHead) == 0x10, "unload head size");
static_assert(offsetof(codegen::ManualMapUnloadState, status) == 0x0C, "unload status");

// Deploys one target-side stage through the same execution stack as every
// other injection stub and runs it with a host-owned request block. The
// request lives in its own allocation (not in the stub page) because the
// engine frees the stub region as soon as the thread finishes, while the
// caller still needs the state the stage wrote afterwards.
//
// `fill` populates the request and receives the address of an aligned
// 16-byte status slot inside that block; `entry` is the module symbol to run.
// When `status_out` is given, the status slot is read back before the block
// is freed. Returns the stage's raw result (its own 1/0 success convention).
template <class Traits, template <class> class Module, class Fill>
auto run_target_stage(Process& process, const RemoteMemory& mem, remote::ExecutionMethod method, const Options& options,
                      Fill&& fill, std::string_view entry, std::uint32_t* status_out = nullptr) -> Result<std::uint64_t>
{
  using Req = codegen::ManualMapRequest<Traits>;
  const std::size_t req_size = sizeof(Req);
  const std::size_t status_off = (req_size + 15) & ~static_cast<std::size_t>(15);
  const std::size_t total = status_off + 16;

  auto alloc =
      mem.requires_low_addresses() ? mem.allocate_low(total, PAGE_READWRITE) : mem.allocate(0, total, PAGE_READWRITE);
  if (!alloc)
    return Result<std::uint64_t>::err(alloc.error());
  const std::uintptr_t block = alloc.value();
  struct Guard
  {
    const RemoteMemory& mem;
    std::uintptr_t base;
    ~Guard()
    {
      (void)mem.free(base);
    }
  } guard{mem, block};

  Req req{};
  fill(req, block + status_off);
  if (auto w = mem.write(block, &req, req_size); !w)
    return Result<std::uint64_t>::err(w.error());

  remote::RemoteExecutor executor(process);
  auto outcome = executor.execute_injection(
      method, Traits::arch, options,
      [](auto& cc) {
        using T = typename std::decay_t<decltype(cc)>::TraitsType;
        (void)cc.template emit_module<Module<T>>();
      },
      [block,
       entry](const remote::RemoteExecutor::DeployInfo& info) -> Result<std::pair<std::uint64_t, std::uint64_t>> {
        const std::uint64_t routine = info.symbol_address(entry);
        if (routine == 0)
          return Result<std::pair<std::uint64_t, std::uint64_t>>::err(
              ErrorCode::InternalError, "target stage symbol not emitted: " + std::string(entry));
        return Result<std::pair<std::uint64_t, std::uint64_t>>::ok({routine, block});
      },
      entry);
  if (!outcome)
    return Result<std::uint64_t>::err(outcome.error());

  if (status_out != nullptr)
  {
    std::uint32_t status = 0;
    if (auto r = mem.read(block + status_off, &status, sizeof(status)); r)
      *status_out = status;
  }
  return Result<std::uint64_t>::ok(outcome.value().result);
}

// M9 C3 (P0-1 step 2): target-side rollback of a loader-owned TLS node. Runs
// MmReleaseTlsModule and returns the NTSTATUS it published (0 == success);
// a closed gate or a missing node surfaces as an error, not a silent no-op.
template <class Traits>
auto rollback_loader_tls_in_target(Process& process, const RemoteMemory& mem, remote::ExecutionMethod method,
                                   const Options& options, std::uintptr_t entry, std::uintptr_t release_tls,
                                   std::uint64_t release_prologue, std::uintptr_t ntdll_base, std::uint64_t ntdll_size)
    -> Result<std::uint32_t>
{
  std::uint32_t status = 0xFFFFFFFFu;
  auto ran = run_target_stage<Traits, codegen::MmReleaseTlsModule>(
      process, mem, method, options,
      [&](auto& req, std::uintptr_t status_slot) {
        using Ptr = typename Traits::Ptr;
        req.loader_entry = static_cast<Ptr>(entry);
        req.loader_release_gate = static_cast<Ptr>(release_tls);
        req.loader_release_prologue = release_prologue;
        req.loader_ntdll_base = static_cast<Ptr>(ntdll_base);
        req.loader_ntdll_size = static_cast<Ptr>(ntdll_size);
        req.loader_release_slot = static_cast<Ptr>(status_slot);
      },
      "ManualMap::ReleaseTls", &status);
  if (!ran)
    return Result<std::uint32_t>::err(ran.error());
  if (ran.value() != 1 || status != 0)
  {
    return Result<std::uint32_t>::err(ErrorCode::RemoteError,
                                      std::format("loader TLS rollback failed (nt 0x{:08X})", status));
  }
  return Result<std::uint32_t>::ok(status);
}

// M9 C4 (P1-2): undo the modules loaded by the Imports stage and the
// RUNTIME_FUNCTION table registered by the Exception stage. `unload_block` is
// the host-owned ManualMapUnloadState the mapping stub filled in.
template <class Traits>
auto unload_manual_map_in_target(Process& process, const RemoteMemory& mem, remote::ExecutionMethod method,
                                 const Options& options, std::uintptr_t unload_block) -> Result<std::uint32_t>
{
  auto ran = run_target_stage<Traits, codegen::MmUnloadModule>(
      process, mem, method, options,
      [unload_block](auto& req, std::uintptr_t) {
        req.import_rollback_slot = static_cast<typename Traits::Ptr>(unload_block);
      },
      "ManualMap::Unload");
  if (!ran)
    return Result<std::uint32_t>::err(ran.error());
  // The stage publishes its NTSTATUS in the unload block itself.
  std::uint32_t status = 0xFFFFFFFFu;
  if (auto r = mem.read(unload_block + codegen::kUnloadStatusOff, &status, sizeof(status)); !r)
    return Result<std::uint32_t>::err(r.error());
  if (ran.value() != 1 || status != 0)
  {
    return Result<std::uint32_t>::err(ErrorCode::RemoteError,
                                      std::format("import/exception unload failed (nt 0x{:08X})", status));
  }
  return Result<std::uint32_t>::ok(status);
}

// Layout shared by both loader-metadata placements:
//   +0x000  dummy LDR_DATA_TABLE_ENTRY (only DllBase set; zeroed otherwise)
//   +0x1F0  rollback status slot (u32 NTSTATUS written by the release stub)
//   +0x1F8  loader-owned state slot (stub writes 1 after detaching the node)
// The block is one page. It is NOT linked into PEB->Ldr: LdrpHandleTlsData
// only reads DllBase to locate the image TLS directory, and the stub nulls the
// loader's LDRP_TLS_ENTRY.ModuleEntry so the dummy page can be freed.
constexpr std::uint64_t kLoaderAuxStateOff = 0x1F8;
constexpr std::uint64_t kLoaderAuxReleaseOff = 0x1F0;
constexpr std::uint64_t kLoaderAuxBlockSize = 0x1000;

struct LoaderAuxLayout
{
  std::uint64_t size{kLoaderAuxBlockSize};
};

auto make_loader_aux_layout() -> LoaderAuxLayout
{
  return LoaderAuxLayout{};
}

// Builds the dummy loader entry in a local buffer with absolute `image_base`
// as DllBase. Callers write the buffer either into a separate aux allocation
// (SectionView) or into the embedded tail of the image allocation.
auto build_loader_aux_block(const Image& /*image*/, const LoaderAuxLayout& layout, bool is64,
                            std::uintptr_t /*block_base*/, std::uintptr_t image_base, std::uint64_t /*size_of_image*/)
    -> std::vector<std::uint8_t>
{
  std::vector<std::uint8_t> block(static_cast<std::size_t>(layout.size), 0);
  const std::uint64_t dll_base_off = is64 ? 0x30 : 0x18;
  if (is64)
    std::memcpy(block.data() + dll_base_off, &image_base, 8);
  else
  {
    const auto v32 = static_cast<std::uint32_t>(image_base);
    std::memcpy(block.data() + dll_base_off, &v32, 4);
  }
  return block;
}

auto map_stage_name(MapStage stage) -> const char*
{
  switch (stage)
  {
  case MapStage::Map:
    return "Map";
  case MapStage::Reloc:
    return "Reloc";
  case MapStage::Cookie:
    return "Cookie";
  case MapStage::Imports:
    return "Imports";
  case MapStage::Exception:
    return "Exception";
  case MapStage::Tls:
    return "Tls";
  case MapStage::Protect:
    return "Protect";
  case MapStage::DllMain:
    return "DllMain";
  case MapStage::Done:
    return "Done";
  case MapStage::SectionMap:
    return "SectionMap";
  case MapStage::LoaderLock:
    return "LoaderLock";
  case MapStage::LoaderTls:
    return "LoaderTls";
  case MapStage::Cleanup:
    return "Cleanup";
  default:
    return "None";
  }
}

auto to_map_stage(std::uint32_t stage) -> MapStage
{
  switch (stage)
  {
  case 1:
    return MapStage::Map;
  case 2:
    return MapStage::Reloc;
  case 3:
    return MapStage::Cookie;
  case 4:
    return MapStage::Imports;
  case 5:
    return MapStage::Exception;
  case 6:
    return MapStage::Tls;
  case 7:
    return MapStage::Protect;
  case 8:
    return MapStage::DllMain;
  case 9:
    return MapStage::Done;
  case 10:
    return MapStage::SectionMap;
  case 11:
    return MapStage::LoaderLock;
  case 12:
    return MapStage::LoaderTls;
  case 13:
    return MapStage::Cleanup;
  default:
    return MapStage::None;
  }
}

}  // namespace

// ---------------------------------------------------------------------------
// LoadLibraryX (detail::inject_load_library, declared in vein.hpp)
// ---------------------------------------------------------------------------
namespace detail
{

auto inject_load_library(Process& process, const Image& image, remote::ExecutionMethod method, const Options& options)
    -> Result<InjectionResult>
{
  if (!image.is_dll())
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "image is not a DLL");
  if (image.source_path().empty())
    return Result<InjectionResult>::err(ErrorCode::InvalidImage,
                                        "LoadLibraryX requires a file-backed image (source path unknown)");

  RemoteMemory mem(process);
  const std::wstring path = image.source_path().wstring();
  const std::size_t path_bytes = (path.size() + 1) * sizeof(wchar_t);
  VEIN_LOG_DEBUG("LoadLibraryX: writing {} bytes of wide path", path_bytes);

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

  VEIN_LOG_DEBUG("LoadLibraryX: kernel32!LoadLibraryExW load_flags=0x{:X}", options.load_flags);
  remote::RemoteExecutor executor(process);
  auto outcome = executor.execute_injection(
      method, process.arch(), options,
      [](auto& cc) {
        using Traits = typename std::decay_t<decltype(cc)>::TraitsType;
        (void)cc.template emit_module<codegen::LoadLibraryExModule<Traits>>();
      },
      [&, remote_path, load_flags = options.load_flags](
          const remote::RemoteExecutor::DeployInfo& info) -> Result<std::pair<std::uint64_t, std::uint64_t>> {
        const std::uint64_t routine = info.symbol_address("LoadLibraryExW");
        const std::uint64_t request_addr = info.symbol_address("LoaderRequest");
        if (routine == 0 || request_addr == 0)
          return Result<std::pair<std::uint64_t, std::uint64_t>>::err(ErrorCode::InternalError,
                                                                      "LoadLibraryExW symbol not emitted");
        auto write_request = [&](auto& req) -> bool {
          using ReqPtr = typename std::decay_t<decltype(req)>::Ptr;
          req.dwFlags = load_flags;
          req.path_ptr = static_cast<ReqPtr>(remote_path);
          req.status_slot = ReqPtr{0};
          req.result_slot = ReqPtr{0};
          return mem.write(static_cast<std::uintptr_t>(request_addr), &req, sizeof(req)).success();
        };
        bool ok = false;
        if (process.arch() == Arch::X64)
        {
          codegen::LoaderRequest<codegen::TraitsX64> req{};
          ok = write_request(req);
        }
        else
        {
          codegen::LoaderRequest<codegen::TraitsX86> req{};
          ok = write_request(req);
        }
        if (!ok)
          return Result<std::pair<std::uint64_t, std::uint64_t>>::err(ErrorCode::RemoteError,
                                                                      "LoaderRequest write failed");
        return Result<std::pair<std::uint64_t, std::uint64_t>>::ok({routine, request_addr});
      },
      "LoadLibraryExW");
  if (!outcome)
  {
    // On timeout the remote thread may still read the path buffer; leak it
    // (same discipline as the stub region in remote/engine.cpp).
    if (outcome.error().code == ErrorCode::Timeout)
      guard.armed = false;
    VEIN_LOG_ERROR("LoadLibraryX failed: {} ({})", outcome.error().message,
                   static_cast<unsigned>(outcome.error().code));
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
  guard.armed = false;  // path buffer freed below explicitly
  if (result.image_base_or_module == 0)
  {
    Error e{};
    e.code = ErrorCode::RemoteError;
    e.message = "LoadLibraryExW returned NULL";
    e.win32_error = result.win32_error;
    VEIN_LOG_ERROR("LoadLibraryExW returned NULL (win32_error={})", e.win32_error);
    (void)mem.free(remote_path);
    return Result<InjectionResult>::err(e);
  }
  (void)mem.free(remote_path);
  VEIN_LOG("LoadLibraryX complete: module={} win32_error={}", result.image_base_or_module, result.win32_error);
  return Result<InjectionResult>::ok(result);
}

}  // namespace detail

// ---------------------------------------------------------------------------
// Loader variant: LdrLoadDll (detail::inject_ldr_load_dll, FR-12/M7)
// ---------------------------------------------------------------------------
namespace detail
{

auto inject_ldr_load_dll(Process& process, const Image& image, remote::ExecutionMethod method, const Options& options)
    -> Result<InjectionResult>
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

  // Host-owned slots (outlive the stub page) for the LdrLoadDll status/base.
  auto alloc_slots = mem.requires_low_addresses() ? mem.allocate_low(2 * sizeof(std::uint64_t), PAGE_READWRITE)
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

  VEIN_LOG_DEBUG("loader inject: kind=LdrLoadDll path_bytes={}", path_bytes);
  // The request's dwFlags field carries the wide length (WCHAR count, excl.
  // NUL) for LdrLoadDll.
  const std::uint32_t req_flags = static_cast<std::uint32_t>(path.size());

  remote::RemoteExecutor executor(process);
  auto outcome = executor.execute_injection(
      method, process.arch(), options,
      [](auto& cc) {
        using Traits = typename std::decay_t<decltype(cc)>::TraitsType;
        (void)cc.template emit_module<codegen::LdrLoadDllModule<Traits>>();
      },
      [&, req_flags, status_slot,
       result_slot](const remote::RemoteExecutor::DeployInfo& info) -> Result<std::pair<std::uint64_t, std::uint64_t>> {
        const std::uint64_t routine = info.symbol_address("LdrLoadDll");
        const std::uint64_t request_addr = info.symbol_address("LoaderRequest");
        if (routine == 0 || request_addr == 0)
          return Result<std::pair<std::uint64_t, std::uint64_t>>::err(ErrorCode::InternalError,
                                                                      "loader symbol not emitted");
        auto fill = [&](auto& req) -> bool {
          using ReqPtr = typename std::decay_t<decltype(req)>::Ptr;
          req.dwFlags = req_flags;
          req.path_ptr = static_cast<ReqPtr>(remote_path);
          req.status_slot = static_cast<ReqPtr>(status_slot);
          req.result_slot = static_cast<ReqPtr>(result_slot);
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
      "LdrLoadDll");
  if (!outcome)
  {
    // On timeout the remote thread may still reference the path/slots; leak
    // them (same discipline as the stub region in remote/engine.cpp).
    if (outcome.error().code == ErrorCode::Timeout)
    {
      path_guard.armed = false;
      slots_guard.armed = false;
    }
    VEIN_LOG_ERROR("loader inject failed: {} (code {})", outcome.error().message,
                   static_cast<unsigned>(outcome.error().code));
    return Result<InjectionResult>::err(outcome.error());
  }

  InjectionResult result{};
  result.stage = MapStage::None;  // loader variants have no ManualMap stages
  result.timed_out = outcome.value().timed_out;
  result.remote_alloc_base = remote_path;
  result.remote_alloc_size = path_bytes;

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
    VEIN_LOG_ERROR("LdrLoadDll failed: nt_status=0x{:08X}", static_cast<std::uint32_t>(nt_status));
    return Result<InjectionResult>::err(e);
  }
  result.image_base_or_module = base;
  result.module_result = static_cast<std::int64_t>(base);
  path_guard.armed = false;
  (void)mem.free(remote_path);
  slots_guard.armed = false;
  (void)mem.free(slots_base);
  VEIN_LOG("LdrLoadDll complete: module={}", base);
  return Result<InjectionResult>::ok(result);
}

}  // namespace detail

// ---------------------------------------------------------------------------
// ManualMap (detail::inject_manual_map, declared in vein.hpp)
// ---------------------------------------------------------------------------
namespace detail
{

auto inject_manual_map(Process& process, const Image& image, remote::ExecutionMethod method, const Options& options)
    -> Result<InjectionResult>
{
  if (!image.is_dll())
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "image is not a DLL");

  const OptionBits option_bits = resolved_option_bits(options);
  const auto opted = [&](ManualMapOptions option) {
    return has_option(option_bits, option);
  };

  RemoteMemory mem(process);
  const std::uint64_t size_of_image = image.size_of_image();
  if (size_of_image == 0)
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "SizeOfImage is zero");
  if (size_of_image > (64ull << 20))
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "SizeOfImage too large");

  std::uint64_t shift = 0;
  if (opted(ManualMapOptions::ShiftModuleBase))
  {
    auto selected_shift = choose_image_shift();
    if (!selected_shift)
      return Result<InjectionResult>::err(selected_shift.error());
    shift = selected_shift.value();
  }
  if (shift > std::numeric_limits<std::uint64_t>::max() - size_of_image)
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument,
                                        "Vein-selected image shift + SizeOfImage overflows");
  // Page-rounded image span: the embedded loader metadata tail is placed after
  // it, so the tail always starts on a fresh page.
  const std::uint64_t image_span = align_up64(size_of_image, 0x1000);

  // Image directories the request block and the loader-metadata decision need.
  const auto imports = image.directory(1);
  const auto delay = image.directory(13);
  const auto exception = image.directory(3);
  const auto tls_dir = image.directory(9);
  // M10 option toggles: disabled stages are expressed by zeroing the request
  // fields the in-target stub branches on, plus host-side gating below.
  const bool resolve_imports = !opted(ManualMapOptions::NoResolveImport);
  const bool resolve_delay = !opted(ManualMapOptions::NoResolveDelayImport);
  const bool enable_exceptions = !opted(ManualMapOptions::NoEnableExceptions);
  const bool execute_tls = !opted(ManualMapOptions::NoExcuteTls);
  const bool run_dllmain = !opted(ManualMapOptions::NoRunDllMain);
  const bool set_page_protections = !opted(ManualMapOptions::NoSetPageProtections);
  const bool clean_dirs = opted(ManualMapOptions::CleanDataDir);
  // Caller-owned tracking metadata is placed in a page-aligned tail of the
  // private image allocation. A SEC_IMAGE view cannot be extended, so a
  // non-zero reservation always forces the allocate+copy path.
  std::uint64_t metadata_tail_size = 0;
  if (options.manual_map_metadata_bytes != 0)
  {
    if (options.manual_map_metadata_bytes > std::numeric_limits<std::uint64_t>::max() - 0xFFFull)
      return Result<InjectionResult>::err(ErrorCode::InvalidArgument, "ManualMap metadata reservation overflows");
    metadata_tail_size = align_up64(static_cast<std::uint64_t>(options.manual_map_metadata_bytes), 0x1000);
    if (metadata_tail_size > (64ull << 20))
      return Result<InjectionResult>::err(ErrorCode::InvalidArgument, "ManualMap metadata reservation is too large");
  }

  // M9.6 loader-owned TLS: probe the target ntdll exact-build gate up front
  // (it does not depend on the image allocation) so a PrivateAllocation can
  // reserve the dummy loader entry inside its own region.
  LoaderTlsProbe tls_probe{};
  if (execute_tls && tls_dir.valid())
    tls_probe = probe_loader_tls(process, mem);
  LoaderAuxLayout loader_layout{};
  const bool want_loader_aux = tls_probe.handle_tls != 0 && tls_probe.tls_list != 0;
  if (want_loader_aux)
  {
    loader_layout = make_loader_aux_layout();
  }

  RemoteAllocKind alloc_kind = RemoteAllocKind::PrivateAllocation;
  std::uintptr_t alloc_base = 0;
  std::uintptr_t image_base = 0;
  // Set once the in-target stub reports that LdrpHandleTlsData created a
  // loader TLS node for this image. From that point LdrpTlsList references the
  // mapped image (its TLS directory/raw data), so the image must never be
  // freed by this host (rollback is deferred, see P0-1 in docs/M9.md).
  bool loader_tls_owned = false;
  // Dummy loader entry block (two-path placement):
  //   * PrivateAllocation: embedded tail of the image allocation
  //     (loader_aux_base = alloc_base + shift + image_span, no separate free).
  //   * SectionView: separate RW allocation (SEC_IMAGE views cannot be
  //     extended, so the dummy page has to live outside the view).
  // Declared before `fail` so early failures can release it.
  std::uintptr_t loader_aux_base = 0;
  std::uintptr_t loader_entry = 0;
  std::uint64_t loader_aux_size = 0;
  bool loader_aux_embedded = false;
  std::uint64_t total_size = shift + size_of_image;  // reported allocation size
  std::uintptr_t loader_state_slot = 0;
  // M9 C3: rollback can only run when the shared gate verified the releaser,
  // so everything below is conditional on it.
  const bool loader_rollback = tls_probe.rollback_available;
  std::uintptr_t loader_release_slot = 0;

  // Section mapping default for file-backed images with no shift: map a
  // SEC_IMAGE view into the target. Any failure falls back to allocate+copy.
  // `ManualMapOptions::MapFromMemory` forces the allocate+copy path instead;
  // a metadata tail reservation also requires the private allocation.
  const bool allow_section_view = !opted(ManualMapOptions::MapFromMemory) && metadata_tail_size == 0;
  if (shift == 0 && allow_section_view)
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
    // Private allocation: image span + shift prefix, plus the embedded loader
    // metadata tail when the exact-build gate matched. The tail is part of the
    // same region so one lifetime covers image and metadata.
    std::uint64_t alloc_size = shift + image_span;
    if (want_loader_aux)
    {
      if (alloc_size > std::numeric_limits<std::uint64_t>::max() - loader_layout.size)
        return Result<InjectionResult>::err(ErrorCode::InvalidArgument, "image allocation + loader metadata overflows");
      alloc_size += loader_layout.size;
    }
    if (metadata_tail_size != 0)
    {
      if (alloc_size > std::numeric_limits<std::uint64_t>::max() - metadata_tail_size)
        return Result<InjectionResult>::err(ErrorCode::InvalidArgument,
                                            "image allocation + tracking metadata overflows");
      alloc_size += metadata_tail_size;
    }
    total_size = alloc_size;
    // RWX for staging: in-target TLS callbacks and DllMain execute from the
    // mapped image before the host flips sections to their loader protections
    // (post-stub Protect below). RW alone faults DEP on the entry point.
    auto alloc = mem.requires_low_addresses()
                     ? mem.allocate_low(static_cast<std::size_t>(alloc_size), PAGE_EXECUTE_READWRITE)
                     : mem.allocate(0, static_cast<std::size_t>(alloc_size), PAGE_EXECUTE_READWRITE);
    if (!alloc)
      return Result<InjectionResult>::err(alloc.error());
    alloc_base = alloc.value();
    alloc_kind = RemoteAllocKind::PrivateAllocation;
    image_base = alloc_base + static_cast<std::uintptr_t>(shift);
    VEIN_LOG_DEBUG("ManualMap: private image region allocated (base=0x{:X}, size=0x{:X})", alloc_base, alloc_size);
  }
  else
  {
    VEIN_LOG_DEBUG("ManualMap: SEC_IMAGE section view mapped (base=0x{:X})", alloc_base);
  }

  // SectionView keeps its metadata in a separate allocation; the private path
  // uses the tail reserved above. Both share the same block layout so the stub
  // treats them identically. Caller-owned tracking metadata sits after the
  // embedded loader aux tail, in the same private allocation.
  std::uintptr_t metadata_base = 0;
  if (want_loader_aux && alloc_kind == RemoteAllocKind::PrivateAllocation)
  {
    loader_aux_base = alloc_base + static_cast<std::uintptr_t>(shift) + static_cast<std::uintptr_t>(image_span);
    loader_aux_size = loader_layout.size;
    loader_aux_embedded = true;
  }
  else if (want_loader_aux && alloc_kind == RemoteAllocKind::SectionView)
  {
    auto aux = mem.requires_low_addresses()
                   ? mem.allocate_low(static_cast<std::size_t>(loader_layout.size), PAGE_READWRITE)
                   : mem.allocate(0, static_cast<std::size_t>(loader_layout.size), PAGE_READWRITE);
    if (aux)
      loader_aux_base = aux.value();
  }
  if (metadata_tail_size != 0 && alloc_kind == RemoteAllocKind::PrivateAllocation)
  {
    const std::uint64_t embedded_aux_size = want_loader_aux ? loader_layout.size : 0;
    metadata_base = alloc_base + static_cast<std::uintptr_t>(shift) + static_cast<std::uintptr_t>(image_span) +
                    static_cast<std::uintptr_t>(embedded_aux_size);
  }

  // Stub-visible state slot: inside the metadata block for both placements.
  if (want_loader_aux && loader_aux_base != 0)
  {
    loader_state_slot = loader_aux_base + kLoaderAuxStateOff;
    loader_release_slot = loader_aux_base + kLoaderAuxReleaseOff;
  }

  // Releases the dummy loader entry. A separate (SectionView) allocation is
  // freed immediately; an embedded tail belongs to the image allocation, so it
  // is only forgotten here and locked down by the Protect stage. After the stub
  // detaches it from LdrpTlsList nothing references the page any more.
  // M9 C3: when the loader node still references the dummy entry (rollback
  // gate open + node adopted), the entry must stay resident until the node is
  // unlinked -- LdrpReleaseTlsEntry locates it through ModuleEntry.
  bool loader_entry_pinned = false;

  auto release_dummy_page = [&]() {
    if (loader_entry_pinned)
      return;  // owned by the loader node: rollback (or leak) decides
    loader_state_slot = 0;
    loader_release_slot = 0;
    loader_entry = 0;
    if (loader_aux_base == 0 || loader_aux_embedded)
      return;  // embedded tail: still needs loader_aux_base for the Protect pass
    (void)mem.free(loader_aux_base);
    loader_aux_base = 0;
  };

  auto release_alloc = [&]() {
    if (alloc_base == 0)
      return;
    if (alloc_kind == RemoteAllocKind::SectionView)
      (void)mem.unmap_view(alloc_base);
    else
      (void)mem.free(alloc_base);
  };

  auto fail = [&](Error error, MapStage stage) -> Result<InjectionResult> {
    if (!loader_tls_owned)
    {
      release_dummy_page();
      release_alloc();
    }
    Error e = error;
    if (e.stage == MapStage::None)
      e.stage = stage;
    VEIN_LOG_ERROR("ManualMap failed at stage {}: {}", map_stage_name(e.stage), e.message);
    return Result<InjectionResult>::err(e);
  };

  if (process.arch() == Arch::X86 &&
      (image_base > 0xFFFFFFFFull || static_cast<std::uint64_t>(image_base) + image_span > 0x100000000ull))
    return fail(Error{ErrorCode::RemoteAddressOutOfRange, "image base exceeds x86 address space"}, MapStage::Map);

  // Apply the host-side stages: for a section view, patch the mapped view in
  // place through RemoteMemory; for a private allocation, patch a local
  // mapped-image buffer and then ship it in one write.
  std::uint64_t cookie_va = 0;
  if (alloc_kind == RemoteAllocKind::SectionView)
  {
    const std::uintptr_t base_capture = image_base;
    auto write_remote = [&mem, base_capture](std::uint64_t rva, const void* data, std::size_t size) -> Result<void> {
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
  // Per-run result slot (owned by the host, lives in the target past the
  // stub's own lifetime): the shellcode writes DllMain's BOOL here so the
  // host can read it back after the engine returns (the stub page itself is
  // freed by the engine before control returns here).
  auto slot_alloc = mem.requires_low_addresses() ? mem.allocate_low(sizeof(std::uint64_t), PAGE_READWRITE)
                                                 : mem.allocate(0, sizeof(std::uint64_t), PAGE_READWRITE);
  if (!slot_alloc)
    return fail(slot_alloc.error(), MapStage::DllMain);
  // M9 audit follow-up (#2): the result slot and the unload block are owned by
  // these guards until a successful return transfers them; every error path
  // (including early returns after the unload block is allocated) frees them.
  ScopedRemoteAllocation result_slot_guard(mem);
  result_slot_guard.adopt(slot_alloc.value());
  const std::uintptr_t result_slot = slot_alloc.value();
  {
    std::uint64_t zero{};
    if (auto w = mem.write(result_slot, &zero, sizeof(zero)); !w)
      return fail(w.error(), MapStage::DllMain);
  }

  // M9 C4: host-owned unload bookkeeping (ManualMapUnloadState). The stub
  // records the modules it loads and the exception table it registers here;
  // it outlives the stub page because release_image consumes it later.
  constexpr std::size_t kUnloadBlockSize = 0x100;
  auto unload_alloc = mem.requires_low_addresses() ? mem.allocate_low(kUnloadBlockSize, PAGE_READWRITE)
                                                   : mem.allocate(0, kUnloadBlockSize, PAGE_READWRITE);
  if (!unload_alloc)
    return fail(unload_alloc.error(), MapStage::Imports);
  ScopedRemoteAllocation unload_guard(mem);
  unload_guard.adopt(unload_alloc.value());
  std::uintptr_t unload_block = unload_alloc.value();

  // M9.6 loader-owned TLS: exact-build gate + dummy LDR_DATA_TABLE_ENTRY.
  // The metadata block placement was decided up front (embedded tail for a
  // PrivateAllocation, separate aux allocation for a SectionView). Write the
  // shared block layout to `loader_aux_base` now; the stub treats both
  // placements identically through loader_entry / loader_state_slot.
  if (loader_aux_base != 0 && loader_state_slot != 0)
  {
    const bool is64 = process.arch() == Arch::X64;
    loader_entry = loader_aux_base;
    loader_aux_size = loader_layout.size;
    auto block = build_loader_aux_block(image, loader_layout, is64, loader_aux_base, image_base, size_of_image);
    if (auto w = mem.write(loader_aux_base, block.data(), block.size()); !w)
      return fail(w.error(), MapStage::Tls);
  }

  // Entry sanity: when an entry RVA is present, the mapped byte there must
  // be readable host-side before any target thread runs it implicitly. Skipped
  // when ManualMapOptions::NoRunDllMain disables the DllMain stage.
  if (run_dllmain && image.entry_point_rva() != 0)
  {
    std::uint8_t probe{};
    const std::uintptr_t probe_addr = image_base + image.entry_point_rva();
    if (auto r = mem.read(probe_addr, &probe, 1); !r)
      return fail(r.error(), MapStage::Map);
  }

  remote::RemoteExecutor executor(process);
  std::uint64_t dllmain_result_value = 0;
  auto outcome = executor.execute_injection(
      method, process.arch(), options,
      [](auto& cc) {
        using Traits = typename std::decay_t<decltype(cc)>::TraitsType;
        (void)cc.template emit_module<codegen::ManualMapModule<Traits>>();
      },
      [&, image_base,
       result_slot](const remote::RemoteExecutor::DeployInfo& info) -> Result<std::pair<std::uint64_t, std::uint64_t>> {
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
          req.import_rva = resolve_imports && imports.valid() ? imports.rva : 0;
          req.import_size = resolve_imports && imports.valid() ? imports.size : 0;
          req.delay_rva = resolve_delay && delay.valid() ? delay.rva : 0;
          req.delay_size = resolve_delay && delay.valid() ? delay.size : 0;
          req.exception_rva = enable_exceptions && exception.valid() ? exception.rva : 0;
          req.exception_size = enable_exceptions && exception.valid() ? exception.size : 0;
          req.tls_rva = execute_tls && tls_dir.valid() ? tls_dir.rva : 0;
          req.tls_size = execute_tls && tls_dir.valid() ? tls_dir.size : 0;
          req.cookie_va = static_cast<ReqPtr>(cookie_va);
          req.entry_rva_or_abs = static_cast<ReqPtr>(run_dllmain ? image.entry_point_rva() : 0);

          req.reserved = static_cast<ReqPtr>(resolved_user_data(options));
          req.option_bits = option_bits;
          req.context_ptr = static_cast<ReqPtr>(info.context_address);
          req.dllmain_result = static_cast<ReqPtr>(result_slot);
          req.status_slot = static_cast<ReqPtr>(nt_status_addr);
          // M9.6 loader-owned TLS (all zero when the gate did not match).
          req.loader_entry = static_cast<ReqPtr>(loader_entry);
          req.loader_aux_base = static_cast<ReqPtr>(loader_aux_base);
          req.loader_aux_size = static_cast<ReqPtr>(loader_aux_size);
          req.loader_tls_gate = static_cast<ReqPtr>(tls_probe.handle_tls);
          req.loader_state_slot = static_cast<ReqPtr>(loader_state_slot);
          req.loader_ntdll_base = static_cast<ReqPtr>(tls_probe.ntdll_base);
          req.loader_ntdll_size = static_cast<ReqPtr>(tls_probe.ntdll_size);
          req.loader_prologue = tls_probe.handle_prologue;
          req.loader_tls_list = static_cast<ReqPtr>(tls_probe.tls_list);
          // M9 C3: publish the rollback gate so the TLS stage keeps the
          // loader node's ModuleEntry intact (LdrpReleaseTlsEntry finds the
          // node through it) and the release stub can be run later.
          req.loader_release_gate = static_cast<ReqPtr>(loader_rollback ? tls_probe.release_tls : 0);
          req.loader_release_prologue = loader_rollback ? tls_probe.release_prologue : 0;
          // M9 C4: unload bookkeeping block (imports loaded / exception table).
          req.import_rollback_slot = static_cast<ReqPtr>(unload_block);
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
  // Did the stub adopt loader-owned TLS? Read the host-owned state slot now;
  // it decides whether the image may ever be freed by this host.
  if (loader_state_slot != 0)
  {
    std::uint64_t state_value = 0;
    if (auto r = mem.read(loader_state_slot, &state_value, sizeof(state_value)); r)
      loader_tls_owned = state_value != 0;
  }
  // The mapping stub kept the node's ModuleEntry intact exactly when the
  // rollback gate was published, so the dummy entry is still referenced by
  // LdrpTlsList and must not be freed until the node is unlinked.
  loader_entry_pinned = loader_tls_owned && loader_rollback && loader_entry != 0;

  // M9 C3: release the loader-owned TLS node that this image registered. Only
  // valid once the stub has finished (it owns the node until then) and only
  // when the shared gate verified the releaser. Returns true when nothing is
  // left registered (rolled back, or never adopted).
  auto rollback_loader_tls = [&]() -> bool {
    if (!loader_tls_owned)
      return true;
    if (!loader_rollback || loader_entry == 0)
      return false;
    const auto status =
        process.arch() == Arch::X64
            ? rollback_loader_tls_in_target<codegen::TraitsX64>(
                  process, mem, remote::ExecutionMethod::NtCreateThreadEx, options, loader_entry, tls_probe.release_tls,
                  tls_probe.release_prologue, tls_probe.ntdll_base, tls_probe.ntdll_size)
            : rollback_loader_tls_in_target<codegen::TraitsX86>(
                  process, mem, remote::ExecutionMethod::NtCreateThreadEx, options, loader_entry, tls_probe.release_tls,
                  tls_probe.release_prologue, tls_probe.ntdll_base, tls_probe.ntdll_size);
    if (!status)
    {
      VEIN_LOG_ERROR("loader-owned TLS rollback failed: {}", status.error().message);
      return false;
    }
    loader_tls_owned = false;
    loader_entry_pinned = false;
    return true;
  };

  // M9 C4: host-side view of the unload block (arch-independent prefix).
  auto unload_head = [&]() -> UnloadHead {
    UnloadHead head{};
    if (unload_block != 0)
      (void)mem.read(unload_block, &head, sizeof(head));
    return head;
  };

  // Undoes imports/exception in the target. Returns true when nothing is left
  // registered (including "nothing was ever recorded").
  auto run_unload = [&]() -> bool {
    if (unload_block == 0)
      return true;
    const auto head = unload_head();
    if (head.import_count == 0 && head.exception_added == 0)
      return true;
    const auto status = process.arch() == Arch::X64
                            ? unload_manual_map_in_target<codegen::TraitsX64>(
                                  process, mem, remote::ExecutionMethod::NtCreateThreadEx, options, unload_block)
                            : unload_manual_map_in_target<codegen::TraitsX86>(
                                  process, mem, remote::ExecutionMethod::NtCreateThreadEx, options, unload_block);
    if (!status)
    {
      VEIN_LOG_ERROR("import/exception unload failed: {}", status.error().message);
      return false;
    }
    return true;
  };

  // Releases everything the stub left behind after a failure: imports and the
  // exception table first (they point into the image), then the loader TLS
  // node, then the image itself. If any rollback fails the image is kept
  // (leaked) because freeing it would leave target references dangling. The
  // unload block is always owned by `unload_guard` here: the guard frees it on
  // every error return, so a failed rollback cannot leak it.
  auto rollback_after_stub = [&](Error& e) {
    const bool had_unload =
        unload_block != 0 && (unload_head().import_count != 0 || unload_head().exception_added != 0);
    const bool had_tls = loader_tls_owned;
    const bool unloaded = run_unload();
    const bool tls_released = rollback_loader_tls();
    unload_guard.reset();
    unload_block = 0;
    if (!unloaded || !tls_released)
    {
      e.message += " (rollback incomplete; image intentionally leaked)";
      return;
    }
    if (had_unload)
      e.message += " (imports and exception table rolled back)";
    if (had_tls)
      e.message += " (loader-owned TLS node rolled back)";
    release_dummy_page();
    release_alloc();
  };

  // Failure after the stub ran (Protect/Cleanup passes): never free the image
  // while target references may still point into it.
  auto fail_after_stub = [&](Error error, MapStage stage) -> Result<InjectionResult> {
    Error e = error;
    if (e.stage == MapStage::None)
      e.stage = stage;
    rollback_after_stub(e);
    VEIN_LOG_ERROR("ManualMap failed at stage {}: {}", map_stage_name(e.stage), e.message);
    return Result<InjectionResult>::err(e);
  };

  if (!outcome)
  {
    Error e = outcome.error();
    if (e.stage == MapStage::None)
      e.stage = MapStage::Map;
    // On timeout the stub may still reference the mapped image/slot; leak
    // them (same discipline as the stub region in remote/engine.cpp). Once
    // loader-owned TLS is adopted LdrpTlsList references the image, so it is
    // never freed here (rollback is deferred - P0-1 in docs/M9.md).
    if (e.code != ErrorCode::Timeout)
    {
      rollback_after_stub(e);
    }
    else
    {
      // The executing stub may still reference the slot / unload block: leak
      // both rather than freeing memory the target could still touch.
      result_slot_guard.abandon();
      unload_guard.abandon();
      unload_block = 0;
      if (loader_tls_owned)
        e.message += " (loader-owned TLS adopted; image intentionally leaked)";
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
    // The stub finished, so whatever it left behind (imports, exception table,
    // loader TLS node) can be rolled back before the image is freed.
    (void)mem.free(result_slot);
    rollback_after_stub(e);
    return Result<InjectionResult>::err(e);
  }

  // Read back DllMain's BOOL from the host-owned result slot (the shellcode
  // wrote it through req.dllmain_result; the slot outlives the stub page).
  {
    std::uint64_t slot_value{};
    if (auto r = mem.read(result_slot, &slot_value, sizeof(slot_value)); r)
      dllmain_result_value = slot_value;
  }
  result_slot_guard.reset();
  // The stub nulled the loader TLS node's ModuleEntry, so the dummy entry is
  // no longer referenced by the loader: release a separate aux allocation now
  // (an embedded tail is locked down by the Protect stage below). When
  // loader-owned TLS was adopted the image itself is referenced by
  // LdrpTlsList and must stay resident (rollback deferred, P0-1 in docs/M9.md).
  release_dummy_page();

  // Protect stage (host-side): after Imports/TLS/DllMain have run, flip
  // each section + the header page to its loader protection. Protecting any
  // earlier would break the import walk (the IAT lives in a RW-by-
  // characteristics section), so this runs last, before returning with the
  // image resident. First make the whole image range PAGE_READONLY so gaps
  // and headers are never left RWX, then apply per-section protections.
  // ManualMapOptions::NoSetPageProtections skips this pass entirely (the
  // staging RWX is left as-is; caller opted out of the no-RWX guarantee).
  if (!set_page_protections)
    VEIN_LOG_WARN("ManualMap: NoSetPageProtections set; staging protections left unchanged (RWX)");
  else
  {
    const std::uint32_t page = 0x1000;
    if (auto pr = mem.protect(image_base, static_cast<std::size_t>(size_of_image), PAGE_READONLY); !pr)
      return fail_after_stub(pr.error(), MapStage::Protect);
    for (const auto& sec : image.sections())
    {
      const std::uint64_t span = sec.virtual_size != 0 ? sec.virtual_size : sec.raw_size;
      if (span == 0)
        continue;
      const std::uint64_t start = static_cast<std::uint64_t>(sec.virtual_address) & ~(page - 1ull);
      const std::uint64_t end = align_up64(static_cast<std::uint64_t>(sec.virtual_address) + span, page);
      if (end <= start)
        continue;
      const std::uintptr_t addr = static_cast<std::uintptr_t>(image_base + start);
      const std::size_t size = static_cast<std::size_t>(end - start);
      if (auto pr = mem.protect(addr, size, section_protect(sec.characteristics)); !pr)
        return fail_after_stub(pr.error(), MapStage::Protect);
    }
    // Shifted-private allocations have a prefix outside the image; lock it
    // down so no staging RWX remains.
    if (shift != 0)
    {
      if (auto pr = mem.protect(alloc_base, static_cast<std::size_t>(shift), PAGE_NOACCESS); !pr)
        return fail_after_stub(pr.error(), MapStage::Protect);
    }
    // Any bytes of a private allocation past SizeOfImage (page rounding and
    // the embedded metadata tail) were staged RWX; lock the remainder to RO
    // first so no staging RWX survives outside the per-section ranges.
    if (alloc_kind == RemoteAllocKind::PrivateAllocation)
    {
      const std::uint64_t tail_start = shift + size_of_image;
      if (total_size > tail_start)
      {
        if (auto pr = mem.protect(alloc_base + static_cast<std::uintptr_t>(tail_start),
                                  static_cast<std::size_t>(total_size - tail_start), PAGE_READONLY);
            !pr)
          return fail_after_stub(pr.error(), MapStage::Protect);
      }
    }
    // Embedded dummy loader entry sits in the same allocation as the image
    // and was staged RWX; lock it down to RW (no execute right) even though
    // the stub only reads/writes it in-target before this point.
    if (loader_aux_embedded && loader_aux_base != 0)
    {
      if (auto pr = mem.protect(loader_aux_base, static_cast<std::size_t>(loader_aux_size), PAGE_READWRITE); !pr)
        return fail_after_stub(pr.error(), MapStage::Protect);
    }
    // Tracking metadata stays writable for the caller (and later unload
    // progress updates) but never executable.
    if (metadata_base != 0 && metadata_tail_size != 0)
    {
      if (auto pr = mem.protect(metadata_base, static_cast<std::size_t>(metadata_tail_size), PAGE_READWRITE); !pr)
        return fail_after_stub(pr.error(), MapStage::Protect);
    }
  }

  // M9.5 Cleanup stage (host-side): scrub selected data directories now that
  // the image is protected and loader work is done. DllMain already ran, so
  // on failure we do NOT tear the image down (the target may hold pointers
  // into it); report the Cleanup error explicitly and leave it resident.
  // ManualMapOptions::CleanDataDir gates this pass.
  // M9 C4 (P1-3): a Cleanup failure no longer discards the mapped image. The
  // module is mapped and DllMain succeeded; the error is attached to the
  // result (stage == Cleanup) so the caller keeps ownership and can release.
  Result<void> cleanup_result = Result<void>::ok();
  if (clean_dirs)
  {
    cleanup_result = clean_data_directories(image, mem, image_base);
    if (!cleanup_result)
    {
      Error e = cleanup_result.error();
      if (e.stage == MapStage::None)
        e.stage = MapStage::Cleanup;
      VEIN_LOG_ERROR("ManualMap cleanup failed: {}", e.message);
      cleanup_result = Result<void>::err(e);
    }
  }

  // User-defined log: emit the terminal outcome (success / timeout / failure)
  // at the level the caller asked for, then return.
  {
    InjectionResult result{};
    result.image_base_or_module = outcome.value().result;
    result.win32_error = outcome.value().win32_error;
    result.stage = to_map_stage(outcome.value().stage);
    result.timed_out = outcome.value().timed_out;
    result.remote_alloc_base = alloc_base;
    result.remote_alloc_size = static_cast<std::size_t>(total_size);
    result.remote_alloc_kind = alloc_kind;
    result.loader_tls_owned = loader_tls_owned;
    // M9 C2: publish the shared gate verdict so `release_image` can decide
    // without re-resolving symbols (and without guessing). Diagnostics only
    // until C3 wires the actual rollback stub.
    result.loader_tls_rollback_available = loader_tls_owned && tls_probe.rollback_available;
    result.loader_handle_tls_rva = tls_probe.handle_tls_rva;
    result.loader_release_tls_rva = tls_probe.rollback_available ? tls_probe.release_tls_rva : 0;
    // M9 C3: everything release_image needs for a target-side rollback.
    if (loader_tls_owned && loader_rollback)
    {
      result.loader_tls_entry = loader_entry;
      result.loader_release_tls = tls_probe.release_tls;
      result.loader_release_prologue = tls_probe.release_prologue;
      result.loader_ntdll_base = tls_probe.ntdll_base;
      result.loader_ntdll_size = tls_probe.ntdll_size;
      result.loader_release_slot = loader_release_slot;
      result.loader_aux_separate = loader_aux_base != 0 && !loader_aux_embedded;
    }
    // Report the dummy-entry block only when it is still alive: an embedded
    // tail (PrivateAllocation) stays inside the image allocation, while a
    // separate SectionView block was already freed by release_dummy_page()
    // after the stub detached it from LdrpTlsList (never hand out a dangling
    // address).
    if (loader_tls_owned && loader_aux_base != 0)
    {
      result.remote_loader_aux_base = loader_aux_base;
      result.remote_loader_aux_size = static_cast<std::size_t>(loader_aux_size);
    }
    // M9 C4: release_image uses this block to unload the imports/exception
    // table before unmapping the image. Ownership moves from the scope guard
    // to the returned result.
    result.import_rollback_block = unload_guard.release();
    unload_block = 0;
    result.metadata_base = metadata_base;
    result.metadata_size = static_cast<std::size_t>(metadata_tail_size);
    result = apply_cleanup_outcome(std::move(result), cleanup_result);
    result.module_result = static_cast<std::int64_t>(dllmain_result_value);
    VEIN_LOG("ManualMap complete: stage={} loader_tls_owned={} base=0x{:X}", map_stage_name(result.stage),
             loader_tls_owned ? 1 : 0, result.image_base_or_module);
    return Result<InjectionResult>::ok(result);
  }
}

// M9 C4 (P1-3): keep ownership on a Cleanup failure. The module is mapped and
// DllMain succeeded; only the header scrub/protection failed, so the result is
// reported with stage == Cleanup and the error attached instead of being
// discarded (which used to leak the image with no way to release it).
auto apply_cleanup_outcome(InjectionResult result, const Result<void>& cleanup) -> InjectionResult
{
  if (!cleanup)
  {
    result.stage = MapStage::Cleanup;
    result.cleanup_error = cleanup.error();
  }
  return result;
}

// M9 C3/C4: unload a ManualMap image before unmapping it. The order matters:
// every target-side reference into the image must be gone first --
//
//   1. imports and the RUNTIME_FUNCTION table (MmUnloadModule): FreeLibrary
//      drops dependency reference counts, RtlDeleteFunctionTable removes the
//      unwind entries that point into the image;
//   2. the loader-owned TLS node (MmReleaseTlsModule, C3): LdrpTlsList stores
//      pointers to the image TLS directory;
//   3. the dummy LDR_DATA_TABLE_ENTRY (separate SectionView block only);
//   4. the image itself (unmap view / free allocation).
//
// Each step refuses to continue when it cannot verify its target-side state:
// freeing the image while it is still registered would leave the target
// pointing at freed memory.
auto release_manual_map_image(Process& process, InjectionResult& result) -> Result<void>
{
  // Idempotent retry contract (M9 audit follow-up #1): every completed step is
  // recorded on `result`, so a retry after a partial failure resumes at the
  // failed step and never touches a remote allocation that was already freed.
  if (result.released)
    return Result<void>::ok();

  // Validate every gate up front: a refused release must leave the target
  // (and this result) untouched, so a later call can still do the work.
  if (!result.loader_tls_unlinked && result.loader_tls_owned &&
      (result.loader_tls_entry == 0 || result.loader_release_tls == 0 || result.loader_ntdll_base == 0 ||
       result.loader_ntdll_size == 0))
    return Result<void>::err(ErrorCode::Unsupported, "loader-owned TLS: rollback gate not published for this result");

  RemoteMemory mem(process);
  Options options{};
  options.timeout = std::chrono::milliseconds(10000);

  if (!result.import_block_freed && result.import_rollback_block != 0)
  {
    // Only run the unload stub when the block still reports work; a block with
    // nothing recorded is just freed.
    UnloadHead head{};
    if (auto r = mem.read(result.import_rollback_block, &head, sizeof(head)); !r)
      return Result<void>::err(r.error());
    if (head.import_count != 0 || head.exception_added != 0)
    {
      const auto status =
          process.arch() == Arch::X64
              ? unload_manual_map_in_target<codegen::TraitsX64>(process, mem, remote::ExecutionMethod::NtCreateThreadEx,
                                                                options, result.import_rollback_block)
              : unload_manual_map_in_target<codegen::TraitsX86>(process, mem, remote::ExecutionMethod::NtCreateThreadEx,
                                                                options, result.import_rollback_block);
      if (!status)
        return Result<void>::err(status.error());
    }
    if (auto f = mem.free(result.import_rollback_block); !f)
      return Result<void>::err(f.error());
    result.import_block_freed = true;
  }

  if (!result.loader_tls_unlinked && result.loader_tls_owned)
  {
    const auto status = process.arch() == Arch::X64
                            ? rollback_loader_tls_in_target<codegen::TraitsX64>(
                                  process, mem, remote::ExecutionMethod::NtCreateThreadEx, options,
                                  result.loader_tls_entry, result.loader_release_tls, result.loader_release_prologue,
                                  result.loader_ntdll_base, result.loader_ntdll_size)
                            : rollback_loader_tls_in_target<codegen::TraitsX86>(
                                  process, mem, remote::ExecutionMethod::NtCreateThreadEx, options,
                                  result.loader_tls_entry, result.loader_release_tls, result.loader_release_prologue,
                                  result.loader_ntdll_base, result.loader_ntdll_size);
    if (!status)
      return Result<void>::err(status.error());
    result.loader_tls_unlinked = true;
  }

  // Node unlinked: the dummy entry is no longer referenced by the loader.
  if (!result.loader_aux_freed && result.loader_tls_owned && result.loader_aux_separate &&
      result.remote_loader_aux_base != 0)
  {
    if (auto f = mem.free(result.remote_loader_aux_base); !f)
      return Result<void>::err(f.error());
    result.loader_aux_freed = true;
  }

  const auto unmap = [&]() -> Result<void> {
    if (result.remote_alloc_kind == RemoteAllocKind::SectionView)
      return mem.unmap_view(result.remote_alloc_base);
    return mem.free(result.remote_alloc_base);
  }();
  if (!unmap)
    return unmap;
  result.released = true;
  return Result<void>::ok();
}

}  // namespace detail

}  // namespace vein
