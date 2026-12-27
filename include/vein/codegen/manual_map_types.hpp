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
  std::uint32_t delay_rva{0};  // delay imports directory RVA (0 == none)
  std::uint32_t delay_size{0};
  std::uint32_t exception_rva{0};  // .pdata directory RVA (0 == none; x64 only)
  std::uint32_t exception_size{0};
  std::uint32_t tls_rva{0};  // TLS directory RVA (0 == none)
  std::uint32_t tls_size{0};
  Ptr cookie_va{0};         // absolute mapped VA of __security_cookie (0 == none)
  Ptr entry_rva_or_abs{0};  // AddressOfEntryPoint as RVA (host stores RVA)
  Ptr reserved{0};          // lpReserved for DllMain
  Ptr context_ptr{0};       // ExecutionContext (stage/nt_status writeback)
  Ptr dllmain_result{0};    // DllMain BOOL on success
  Ptr status_slot{0};       // == context_ptr + 0x30 (nt_status), precomputed
  // M10 option bitmask (vein::OptionsType). Read in-target for the only toggle
  // the host cannot express by zeroing a request field: RunUnderLdrLock.
  std::uint32_t option_bits{0};

  // --- M9.6 loader-owned TLS (append-only after pad0) ---
  // Dummy LDR_DATA_TABLE_ENTRY lives in a host-owned remote block. It is NOT
  // linked into PEB->Ldr; the stub passes it to LdrpHandleTlsData and then
  // nulls the loader's LDRP_TLS_ENTRY.ModuleEntry so the block can be freed.
  Ptr loader_entry{0};               // &dummy entry (0 == loader TLS unavailable)
  Ptr loader_aux_base{0};            // dummy entry block base (freed after detach)
  Ptr loader_aux_size{0};            // auxiliary block size
  Ptr loader_tls_gate{0};            // gated &LdrpHandleTlsData in target (0 == none)
  Ptr loader_state_slot{0};          // host-owned u64: 1 == loader TLS node detach done
  Ptr loader_ntdll_base{0};          // target ntdll base (in-target gate range check)
  Ptr loader_ntdll_size{0};          // target ntdll SizeOfImage
  std::uint64_t loader_prologue{0};  // first 8 prologue bytes of LdrpHandleTlsData
  // Gated &LdrpTlsList in the target: the stub walks it to detach the dummy
  // LDR_DATA_TABLE_ENTRY pointer from the loader's LDRP_TLS_ENTRY.
  Ptr loader_tls_list{0};

  // --- cross-stage state (append-only after the M9.6 TLS fields) ---
  // The stage modules can run standalone (tests) or be composed by the
  // ManualMap entry, so values the monolith kept in stack locals live here:
  // the manual TLS block/index (installed by the TLS stage, released by the
  // cleanup stage) and the loader-lock cookie/held flag/unlock function
  // (taken by the loader-lock stage, released by every stage epilogue).
  Ptr tls_block{0};           // HeapAlloc'd manual TLS block (0 == none)
  Ptr tls_index{0};           // TLS slot index the block was installed at
  Ptr loader_lock_held{0};    // 1 == LdrLockLoaderLock succeeded
  Ptr loader_lock_cookie{0};  // cookie returned by LdrLockLoaderLock
  Ptr loader_unlock_fn{0};    // resolved LdrUnlockLoaderLock

  // --- M9 C3 rollback (append-only after the cross-stage fields) ---
  // Gated &LdrpReleaseTlsEntry in the target (0 == no rollback). The stub
  // takes the loader lock, calls it with `loader_entry` (the dummy entry the
  // loader node still references), and reports the NTSTATUS through
  // `loader_release_slot` (host-owned, written in-target).
  Ptr loader_release_gate{0};
  std::uint64_t loader_release_prologue{0};  // first 8 prologue bytes
  Ptr loader_release_slot{0};                // host-owned u32 NTSTATUS out

  // --- M9 C4 unload bookkeeping (append-only) ---
  // Host-owned ManualMapUnloadState block (see below): the Imports stage
  // records every module it loaded through LoadLibraryW and the Exception
  // stage records the RtlAddFunctionTable registration. MmUnloadModule
  // consumes both on failure or release.
  Ptr import_rollback_slot{0};
};

// M9 C4 (P1-2): host-owned unload bookkeeping. Lives in its own remote
// allocation because the stub data page (and the request inside it) is freed
// as soon as the injection thread finishes, while the state is still needed
// when the image is released later.
//
// The Imports stage appends each HMODULE returned by LoadLibraryW, so the
// unload only frees modules this injection loaded - never one the target
// already had (FreeLibrary would drop somebody else's reference). The
// Exception stage stores the RUNTIME_FUNCTION table it registered so the
// unload can call RtlDeleteFunctionTable before the image goes away.
inline constexpr std::uint32_t k_max_tracked_imports = 24;

// Fixed-width on purpose: the block is host-owned and read by both sides, so
// one layout serves x64 and x86 targets (a 32-bit HMODULE simply occupies the
// low half of its 8-byte slot). Only the request itself uses target-width
// pointers.
struct ManualMapUnloadState
{
  std::uint32_t import_count{0};                   // entries used in `imports`
  std::uint32_t import_overflow{0};                // loaded modules that did not fit
  std::uint32_t exception_added{0};                // 1 == RtlAddFunctionTable succeeded
  std::uint32_t status{0};                         // NTSTATUS of the last unload run
  std::uint64_t exception_table{0};                // base + exception_rva
  std::uint64_t exception_count{0};                // exception_size / sizeof(RUNTIME_FUNCTION)
  std::uint64_t imports[k_max_tracked_imports]{};  // HMODULEs owned by this injection
};
// Offsets used by the shellcode that fills/consumes the block.
inline constexpr std::uint32_t kUnloadStatusOff = 0x0C;
inline constexpr std::uint32_t kUnloadExceptionTableOff = 0x10;
inline constexpr std::uint32_t kUnloadImportsOff = 0x20;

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
static_assert(offsetof(ManualMapRequest<TraitsX86>, option_bits) == 0x50, "x86 req option_bits");
static_assert(offsetof(ManualMapRequest<TraitsX64>, option_bits) == 0x70, "x64 req option_bits");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_entry) == 0x78, "x64 req loader_entry");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_aux_base) == 0x80, "x64 req loader_aux_base");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_aux_size) == 0x88, "x64 req loader_aux_size");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_tls_gate) == 0x90, "x64 req loader_tls_gate");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_state_slot) == 0x98, "x64 req loader_state_slot");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_ntdll_base) == 0xA0, "x64 req loader_ntdll_base");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_ntdll_size) == 0xA8, "x64 req loader_ntdll_size");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_prologue) == 0xB0, "x64 req loader_prologue");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_tls_list) == 0xB8, "x64 req loader_tls_list");
static_assert(offsetof(ManualMapRequest<TraitsX64>, tls_block) == 0xC0, "x64 req tls_block");
static_assert(offsetof(ManualMapRequest<TraitsX64>, tls_index) == 0xC8, "x64 req tls_index");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_lock_held) == 0xD0, "x64 req loader_lock_held");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_lock_cookie) == 0xD8, "x64 req loader_lock_cookie");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_unlock_fn) == 0xE0, "x64 req loader_unlock_fn");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_release_gate) == 0xE8, "x64 req release gate");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_release_prologue) == 0xF0, "x64 req release prologue");
static_assert(offsetof(ManualMapRequest<TraitsX64>, loader_release_slot) == 0xF8, "x64 req release slot");
static_assert(offsetof(ManualMapRequest<TraitsX64>, import_rollback_slot) == 0x100, "x64 req import rollback");
static_assert(sizeof(ManualMapRequest<TraitsX64>) == 0x108, "x64 req size");
static_assert(offsetof(ManualMapUnloadState, imports) == 0x20, "unload imports");
static_assert(sizeof(ManualMapUnloadState) == 0xE0, "unload size");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_entry) == 0x54, "x86 req loader_entry");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_aux_base) == 0x58, "x86 req loader_aux_base");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_aux_size) == 0x5C, "x86 req loader_aux_size");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_tls_gate) == 0x60, "x86 req loader_tls_gate");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_state_slot) == 0x64, "x86 req loader_state_slot");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_ntdll_base) == 0x68, "x86 req loader_ntdll_base");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_ntdll_size) == 0x6C, "x86 req loader_ntdll_size");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_prologue) == 0x70, "x86 req loader_prologue");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_tls_list) == 0x78, "x86 req loader_tls_list");
static_assert(offsetof(ManualMapRequest<TraitsX86>, tls_block) == 0x7C, "x86 req tls_block");
static_assert(offsetof(ManualMapRequest<TraitsX86>, tls_index) == 0x80, "x86 req tls_index");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_lock_held) == 0x84, "x86 req loader_lock_held");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_lock_cookie) == 0x88, "x86 req loader_lock_cookie");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_unlock_fn) == 0x8C, "x86 req loader_unlock_fn");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_release_gate) == 0x90, "x86 req release gate");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_release_prologue) == 0x98, "x86 req release prologue");
static_assert(offsetof(ManualMapRequest<TraitsX86>, loader_release_slot) == 0xA0, "x86 req release slot");
static_assert(offsetof(ManualMapRequest<TraitsX86>, import_rollback_slot) == 0xA4, "x86 req import rollback");
static_assert(sizeof(ManualMapRequest<TraitsX86>) == 0xA8, "x86 req size");

}  // namespace vein::codegen
