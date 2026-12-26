#pragma once

#include <cstddef>
#include <cstdint>

#include <asmjit/core.h>
#include <asmjit/x86.h>

#include "vein/core/arch.hpp"

namespace vein::codegen
{

// Compile-time description of a *target* architecture. Everything the
// code generators need (pointer width, TEB access, register conventions,
// PEB/TEB offsets) lives here so the same host build can emit x86 and x64
// shellcode. Never derive these from the host build.
struct TraitsX86
{
  static constexpr vein::Arch arch = vein::Arch::X86;
  static constexpr bool is_x64 = false;
  static constexpr std::size_t pointer_size = 4;
  static constexpr std::uint32_t page_size = 0x1000;

  // TEB is reached through fs:[0x18] (TEB.Self); PEB is at TEB+0x30,
  // ThreadClientId.TID == +0x24, LastErrorValue == +0x34 (x86 TEB layout).
  // NOTE: fs:[0x18] is Self (the TEB itself), gs:[0x30] on x64 likewise;
  // the PEB pointer field is at +0x30 (x86) / +0x60 (x64). Reading PEB.Ldr
  // through Self faults (TEB+0x18 == 0).
  static constexpr std::uint32_t teb_offset = 0x30;
  static constexpr std::uint32_t teb_tid_offset = 0x24;
  static constexpr std::uint32_t teb_last_error_offset = 0x34;
  // TEB.ThreadLocalStoragePointer is a POINTER to a heap array of
  // PVOID[64] (the first 64 slots), pointed to from TEB+0x2C (x86) /
  // TEB+0x58 (x64) -- verified live: the array is NOT inline in the TEB.
  static constexpr std::uint32_t teb_tls_pointer_offset = 0x2C;

  // PEB32: Ldr(0x0C); PEB_LDR_DATA.InMemoryOrderModuleList at +0x14.
  // LDR_DATA_TABLE_ENTRY32: InLoadOrderLinks(0), InMemoryOrderLinks(0x08),
  // InInitializationOrderLinks(0x10), DllBase(0x18), EntryPoint(0x1C),
  // SizeOfImage(0x20), FullDllName(0x24), BaseDllName(0x2C).
  // Entry-relative offsets below are relative to the LIST_ENTRY pointer, i.e.
  // BaseDllName.Length = link + (0x2C - 0x08) = link + 0x24, Buffer = +0x28,
  // DllBase = link + (0x18 - 0x08) = link + 0x10.
  static constexpr std::uint32_t peb_ldr_offset = 0x0C;
  static constexpr std::uint32_t ldr_in_memory_order_offset = 0x14;
  static constexpr std::uint32_t ldr_entry_flink_offset = 0x00;
  static constexpr std::uint32_t ldr_entry_back_link_offset = 0x04;
  static constexpr std::uint32_t ldr_entry_base_dll_name_offset = 0x24;         // link-relative Length
  static constexpr std::uint32_t ldr_entry_base_dll_name_buffer_offset = 0x28;  // link-relative Buffer
  static constexpr std::uint32_t ldr_entry_dll_base_offset = 0x10;              // link-relative

  // Fabricated loader entry (M9.6): full LDR_DATA_TABLE_ENTRY32 layout,
  // entry-relative. A PEB->Ldr list head points at the link field INSIDE the
  // entry, hence the separate entry-relative link offsets below.
  static constexpr std::uint32_t ldr_in_load_order_offset = 0x0C;        // PEB_LDR_DATA
  static constexpr std::uint32_t ldr_in_init_order_offset = 0x1C;        // PEB_LDR_DATA
  static constexpr std::uint32_t ldr_entry_in_load_order_link = 0x00;    // entry-relative
  static constexpr std::uint32_t ldr_entry_in_memory_order_link = 0x08;  // entry-relative
  static constexpr std::uint32_t ldr_entry_in_init_order_link = 0x10;    // entry-relative
  static constexpr std::uint32_t ldr_entry_dll_base = 0x18;              // entry-relative
  static constexpr std::uint32_t ldr_entry_entry_point = 0x1C;           // entry-relative
  static constexpr std::uint32_t ldr_entry_size_of_image = 0x20;         // entry-relative
  static constexpr std::uint32_t ldr_entry_full_dll_name = 0x24;         // entry-relative UNICODE_STRING
  static constexpr std::uint32_t ldr_entry_flags = 0x34;                 // entry-relative
  static constexpr std::uint32_t ldr_entry_obsolete_load_count = 0x38;   // entry-relative
  static constexpr std::uint32_t ldr_entry_tls_index = 0x3A;             // entry-relative
  static constexpr std::uint32_t ldr_entry_load_reason = 0x94;           // entry-relative
  static constexpr std::uint32_t ldr_entry_size = 0xB8;                  // sizeof(LDR_DATA_TABLE_ENTRY32)

  // LDRP_TLS_ENTRY (node in LdrpTlsList): LIST_ENTRY TlsEntryLinks at +0,
  // IMAGE_TLS_DIRECTORY32 at +0x08, ModuleEntry at +0x20. Confirmed by the
  // ntdll x86 LdrpFindTlsEntry prologue (`cmp %ecx,0x20(%eax)`).
  static constexpr std::uint32_t tls_entry_module_offset = 0x20;  // ModuleEntry

  using Ptr = std::uint32_t;

  // x86 register helpers. asmjit 1.25 has no gpz(); pointer-size registers
  // are the 32-bit forms. NEVER use r8-r15 or 64-bit forms in x86 code:
  // the assembler encodes them with a REX prefix, corrupting execution.
  [[nodiscard]] static constexpr auto ax() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::eax;
  }
  [[nodiscard]] static constexpr auto cx() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::ecx;
  }
  [[nodiscard]] static constexpr auto dx() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::edx;
  }
  [[nodiscard]] static constexpr auto bx() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::ebx;
  }
  [[nodiscard]] static constexpr auto sp() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::esp;
  }
  [[nodiscard]] static constexpr auto si() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::esi;
  }
  [[nodiscard]] static constexpr auto di() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::edi;
  }
  // 32-bit view of a pointer register (identity on x86; counts on x64).
  [[nodiscard]] static constexpr auto lo32(asmjit::x86::Gp reg) noexcept -> asmjit::x86::Gp
  {
    return reg.r32();
  }

  [[nodiscard]] static constexpr auto asmjit_arch() noexcept -> asmjit::Arch
  {
    return asmjit::Arch::kX86;
  }
};

struct TraitsX64
{
  static constexpr vein::Arch arch = vein::Arch::X64;
  static constexpr bool is_x64 = true;
  static constexpr std::size_t pointer_size = 8;
  static constexpr std::uint32_t page_size = 0x1000;

  // TEB is reached through gs:[0x30] (TEB.Self); PEB is at TEB+0x60,
  // ThreadClientId.TID == +0x48, LastErrorValue == +0x68 (x64 TEB layout).
  // NOTE: gs:[0x30] is Self (the TEB itself), not the PEB.
  static constexpr std::uint32_t teb_offset = 0x60;
  static constexpr std::uint32_t teb_tid_offset = 0x48;
  static constexpr std::uint32_t teb_last_error_offset = 0x68;
  // TEB.ThreadLocalStoragePointer is a POINTER to a heap array of
  // PVOID[64] (the first 64 slots), pointed to from TEB+0x2C (x86) /
  // TEB+0x58 (x64) -- verified live: the array is NOT inline in the TEB.
  static constexpr std::uint32_t teb_tls_pointer_offset = 0x58;

  // PEB64: Ldr(0x18); PEB_LDR_DATA.InMemoryOrderModuleList at +0x20.
  // LDR_DATA_TABLE_ENTRY64 (entry-relative): InMemoryOrderLinks at +0x10,
  // DllBase at +0x30, FullDllName at +0x48, BaseDllName at +0x58.
  // Link-relative: BaseDllName.Length = link + (0x58 - 0x10) = link + 0x48,
  // Buffer = +0x50, DllBase = link + (0x30 - 0x10) = link + 0x20.
  // (The previous 0x38/0x40/0x10 values read FullDllName -- verified against
  // live entries: kernel32 base at link+0x20, "KERNEL32.DLL" at link+0x48/+0x50.)
  static constexpr std::uint32_t peb_ldr_offset = 0x18;
  static constexpr std::uint32_t ldr_in_memory_order_offset = 0x20;
  static constexpr std::uint32_t ldr_entry_flink_offset = 0x00;
  static constexpr std::uint32_t ldr_entry_back_link_offset = 0x08;
  static constexpr std::uint32_t ldr_entry_base_dll_name_offset = 0x48;         // link-relative Length
  static constexpr std::uint32_t ldr_entry_base_dll_name_buffer_offset = 0x50;  // link-relative Buffer
  static constexpr std::uint32_t ldr_entry_dll_base_offset = 0x20;              // link-relative

  // Fabricated loader entry (M9.6): full LDR_DATA_TABLE_ENTRY64 layout,
  // entry-relative (verified against live entries on this Windows build).
  static constexpr std::uint32_t ldr_in_load_order_offset = 0x10;        // PEB_LDR_DATA
  static constexpr std::uint32_t ldr_in_init_order_offset = 0x30;        // PEB_LDR_DATA
  static constexpr std::uint32_t ldr_entry_in_load_order_link = 0x00;    // entry-relative
  static constexpr std::uint32_t ldr_entry_in_memory_order_link = 0x10;  // entry-relative
  static constexpr std::uint32_t ldr_entry_in_init_order_link = 0x20;    // entry-relative
  static constexpr std::uint32_t ldr_entry_dll_base = 0x30;              // entry-relative
  static constexpr std::uint32_t ldr_entry_entry_point = 0x38;           // entry-relative
  static constexpr std::uint32_t ldr_entry_size_of_image = 0x40;         // entry-relative
  static constexpr std::uint32_t ldr_entry_full_dll_name = 0x48;         // entry-relative UNICODE_STRING
  static constexpr std::uint32_t ldr_entry_flags = 0x68;                 // entry-relative
  static constexpr std::uint32_t ldr_entry_obsolete_load_count = 0x6C;   // entry-relative
  static constexpr std::uint32_t ldr_entry_tls_index = 0x6E;             // entry-relative
  static constexpr std::uint32_t ldr_entry_load_reason = 0x10C;          // entry-relative
  static constexpr std::uint32_t ldr_entry_size = 0x138;                 // sizeof(LDR_DATA_TABLE_ENTRY64)

  // LDRP_TLS_ENTRY (node in LdrpTlsList): LIST_ENTRY TlsEntryLinks at +0,
  // IMAGE_TLS_DIRECTORY64 at +0x08, ModuleEntry at +0x38. Confirmed by the
  // ntdll x64 LdrpFindTlsEntry (`cmp %rcx,0x38(%rax)`).
  static constexpr std::uint32_t tls_entry_module_offset = 0x38;  // ModuleEntry

  using Ptr = std::uint64_t;

  // x64 register helpers (see TraitsX86 for why these bypass gpz()).
  [[nodiscard]] static constexpr auto ax() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::rax;
  }
  [[nodiscard]] static constexpr auto cx() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::rcx;
  }
  [[nodiscard]] static constexpr auto dx() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::rdx;
  }
  [[nodiscard]] static constexpr auto bx() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::rbx;
  }
  [[nodiscard]] static constexpr auto sp() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::rsp;
  }
  [[nodiscard]] static constexpr auto si() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::rsi;
  }
  [[nodiscard]] static constexpr auto di() noexcept -> asmjit::x86::Gp
  {
    return asmjit::x86::rdi;
  }
  [[nodiscard]] static constexpr auto lo32(asmjit::x86::Gp reg) noexcept -> asmjit::x86::Gp
  {
    return reg.r32();
  }

  [[nodiscard]] static constexpr auto asmjit_arch() noexcept -> asmjit::Arch
  {
    return asmjit::Arch::kX64;
  }
};

}  // namespace vein::codegen
