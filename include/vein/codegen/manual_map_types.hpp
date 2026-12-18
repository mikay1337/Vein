#pragma once

// Host/shellcode-shared layout for the ManualMap parameter block. The block
// lives in the stub's RW data page; the host writes it during deploy, the
// shellcode reads/updates its fields in-target. Target-width pointers only.

#include <cstddef>
#include <cstdint>

#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

inline constexpr Symbol k_symbol_manual_map = "ManualMap";
inline constexpr Symbol k_symbol_manual_map_request = "ManualMapRequest";

// MapStage values mirrored here so the shellcode stores literals that match
// vein::MapStage (see core/result.hpp); kept in sync by the static_asserts
// below.
inline constexpr std::uint32_t k_stage_map = 1;
inline constexpr std::uint32_t k_stage_reloc = 2;
inline constexpr std::uint32_t k_stage_cookie = 3;
inline constexpr std::uint32_t k_stage_imports = 4;
inline constexpr std::uint32_t k_stage_exception = 5;
inline constexpr std::uint32_t k_stage_tls = 6;
inline constexpr std::uint32_t k_stage_protect = 7;
inline constexpr std::uint32_t k_stage_dllmain = 8;
inline constexpr std::uint32_t k_stage_done = 9;
// M9 append-only stages (identical numeric values to vein::MapStage).
inline constexpr std::uint32_t k_stage_section_map = 10;
inline constexpr std::uint32_t k_stage_loader_lock = 11;
inline constexpr std::uint32_t k_stage_loader_tls = 12;
inline constexpr std::uint32_t k_stage_cleanup = 13;

template <class Traits>
struct ManualMapRequest
{
  using Ptr = typename Traits::Ptr;

  Ptr image_base{0};            // mapped image base (host-filled, rebased per stage?)
  Ptr delta{0};                 // image_base - preferred ImageBase (int64 bias)
  std::uint64_t image_size{0};  // SizeOfImage (always native uint64 in block)
  std::uint32_t reloc_rva{0};   // basereloc directory RVA (0 == none)
  std::uint32_t reloc_size{0};
  std::uint32_t import_rva{0};  // normal imports directory RVA (0 == none)
  std::uint32_t import_size{0};
  std::uint32_t delay_rva{0};   // delay imports directory RVA (0 == none)
  std::uint32_t delay_size{0};
  std::uint32_t exception_rva{0};  // .pdata directory RVA (0 == none; x64 only)
  std::uint32_t exception_size{0};
  std::uint32_t tls_rva{0};     // TLS directory RVA (0 == none)
  std::uint32_t tls_size{0};
  Ptr cookie_va{0};             // absolute mapped VA of __security_cookie (0 == none)
  Ptr entry_rva_or_abs{0};      // AddressOfEntryPoint as RVA (host stores RVA)
  Ptr reserved{0};              // lpReserved for DllMain
  Ptr context_ptr{0};           // ExecutionContext (stage/nt_status writeback)
  Ptr dllmain_result{0};        // DllMain BOOL on success
  Ptr status_slot{0};           // == context_ptr + 0x30 (nt_status), precomputed
  std::uint32_t pad0{0};
};

static_assert(offsetof(ManualMapRequest<TraitsX64>, image_base) == 0x00, "x64 req image_base");
static_assert(offsetof(ManualMapRequest<TraitsX64>, delta) == 0x08, "x64 req delta");
static_assert(offsetof(ManualMapRequest<TraitsX64>, image_size) == 0x10, "x64 req image_size");
static_assert(offsetof(ManualMapRequest<TraitsX64>, reloc_rva) == 0x18, "x64 req reloc_rva");
static_assert(offsetof(ManualMapRequest<TraitsX64>, cookie_va) == 0x40, "x64 req cookie_va");
static_assert(offsetof(ManualMapRequest<TraitsX86>, cookie_va) == 0x38, "x86 req cookie_va");
static_assert(offsetof(ManualMapRequest<TraitsX64>, entry_rva_or_abs) == 0x48, "x64 req entry");
static_assert(offsetof(ManualMapRequest<TraitsX64>, reserved) == 0x50, "x64 req reserved");
static_assert(offsetof(ManualMapRequest<TraitsX64>, context_ptr) == 0x58, "x64 req context_ptr");
static_assert(offsetof(ManualMapRequest<TraitsX64>, dllmain_result) == 0x60, "x64 req dllmain_result");
static_assert(offsetof(ManualMapRequest<TraitsX64>, status_slot) == 0x68, "x64 req status_slot");
static_assert(offsetof(ManualMapRequest<TraitsX86>, image_base) == 0x00, "x86 req image_base");
static_assert(offsetof(ManualMapRequest<TraitsX86>, delta) == 0x04, "x86 req delta");
static_assert(offsetof(ManualMapRequest<TraitsX86>, image_size) == 0x08, "x86 req image_size");
static_assert(offsetof(ManualMapRequest<TraitsX86>, reloc_rva) == 0x10, "x86 req reloc_rva");
static_assert(offsetof(ManualMapRequest<TraitsX86>, entry_rva_or_abs) == 0x3C, "x86 req entry");
static_assert(offsetof(ManualMapRequest<TraitsX86>, context_ptr) == 0x44, "x86 req context_ptr");
static_assert(offsetof(ManualMapRequest<TraitsX86>, dllmain_result) == 0x48, "x86 req dllmain_result");
static_assert(offsetof(ManualMapRequest<TraitsX86>, status_slot) == 0x4C, "x86 req status_slot");

}  // namespace vein::codegen
