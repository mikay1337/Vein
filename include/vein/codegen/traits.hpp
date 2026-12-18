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

  // TEB is reached through fs:[0x18]; ThreadClientId.TID == +0x24,
  // LastErrorValue == +0x34 (x86 TEB layout).
  static constexpr std::uint32_t teb_offset = 0x18;
  static constexpr std::uint32_t teb_tid_offset = 0x24;
  static constexpr std::uint32_t teb_last_error_offset = 0x34;

  // PEB32: BeingDebugged(2), Ldr(0x0C). InMemoryOrderModuleList sits at
  // LDR_DATA_TABLE_ENTRY +0x14 (Flink at +0x14 - the entry CONTAINS the link,
  // so entry_base = link - 0x14), BaseDllName at +0x2C, DllBase at +0x18.
  // Entry-relative offsets below are relative to the LIST_ENTRY pointer, i.e.
  // BaseDllName = link + (0x2C - 0x14) = link + 0x18, DllBase = link + 0x04.
  static constexpr std::uint32_t peb_ldr_offset = 0x0C;
  static constexpr std::uint32_t ldr_in_memory_order_offset = 0x14;
  static constexpr std::uint32_t ldr_entry_flink_offset = 0x00;
  static constexpr std::uint32_t ldr_entry_back_link_offset = 0x04;
  static constexpr std::uint32_t ldr_entry_base_dll_name_offset = 0x18;  // link-relative Length
  static constexpr std::uint32_t ldr_entry_base_dll_name_buffer_offset = 0x1C;  // link-relative Buffer
  static constexpr std::uint32_t ldr_entry_dll_base_offset = 0x04;  // link-relative

  using Ptr = std::uint32_t;

  // x86 register helpers. asmjit 1.25 has no gpz(); pointer-size registers
  // are the 32-bit forms. NEVER use r8-r15 or 64-bit forms in x86 code:
  // the assembler encodes them with a REX prefix, corrupting execution.
  [[nodiscard]] static constexpr auto ax() noexcept -> asmjit::x86::Gp { return asmjit::x86::eax; }
  [[nodiscard]] static constexpr auto cx() noexcept -> asmjit::x86::Gp { return asmjit::x86::ecx; }
  [[nodiscard]] static constexpr auto dx() noexcept -> asmjit::x86::Gp { return asmjit::x86::edx; }
  [[nodiscard]] static constexpr auto bx() noexcept -> asmjit::x86::Gp { return asmjit::x86::ebx; }
  [[nodiscard]] static constexpr auto sp() noexcept -> asmjit::x86::Gp { return asmjit::x86::esp; }
  [[nodiscard]] static constexpr auto si() noexcept -> asmjit::x86::Gp { return asmjit::x86::esi; }
  [[nodiscard]] static constexpr auto di() noexcept -> asmjit::x86::Gp { return asmjit::x86::edi; }
  // 32-bit view of a pointer register (identity on x86; counts on x64).
  [[nodiscard]] static constexpr auto lo32(asmjit::x86::Gp reg) noexcept -> asmjit::x86::Gp { return reg.r32(); }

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

  // TEB is reached through gs:[0x30]; ThreadClientId.TID == +0x48,
  // LastErrorValue == +0x68 (x64 TEB layout).
  static constexpr std::uint32_t teb_offset = 0x30;
  static constexpr std::uint32_t teb_tid_offset = 0x48;
  static constexpr std::uint32_t teb_last_error_offset = 0x68;

  // PEB64: BeingDebugged(2), Ldr(0x18). InMemoryOrderModuleList at
  // LDR_DATA_TABLE_ENTRY +0x20 (Flink at +0x20), BaseDllName at +0x58,
  // DllBase at +0x30. Entry-relative offsets below are LINK-relative:
  // BaseDllName.Length = link + (0x58 - 0x20) = link + 0x38, Buffer = +0x40,
  // DllBase = link + (0x30 - 0x20) = link + 0x10.
  static constexpr std::uint32_t peb_ldr_offset = 0x18;
  static constexpr std::uint32_t ldr_in_memory_order_offset = 0x20;
  static constexpr std::uint32_t ldr_entry_flink_offset = 0x00;
  static constexpr std::uint32_t ldr_entry_back_link_offset = 0x08;
  static constexpr std::uint32_t ldr_entry_base_dll_name_offset = 0x38;  // link-relative Length
  static constexpr std::uint32_t ldr_entry_base_dll_name_buffer_offset = 0x40;  // link-relative Buffer
  static constexpr std::uint32_t ldr_entry_dll_base_offset = 0x10;  // link-relative

  using Ptr = std::uint64_t;

  // x64 register helpers (see TraitsX86 for why these bypass gpz()).
  [[nodiscard]] static constexpr auto ax() noexcept -> asmjit::x86::Gp { return asmjit::x86::rax; }
  [[nodiscard]] static constexpr auto cx() noexcept -> asmjit::x86::Gp { return asmjit::x86::rcx; }
  [[nodiscard]] static constexpr auto dx() noexcept -> asmjit::x86::Gp { return asmjit::x86::rdx; }
  [[nodiscard]] static constexpr auto bx() noexcept -> asmjit::x86::Gp { return asmjit::x86::rbx; }
  [[nodiscard]] static constexpr auto sp() noexcept -> asmjit::x86::Gp { return asmjit::x86::rsp; }
  [[nodiscard]] static constexpr auto si() noexcept -> asmjit::x86::Gp { return asmjit::x86::rsi; }
  [[nodiscard]] static constexpr auto di() noexcept -> asmjit::x86::Gp { return asmjit::x86::rdi; }
  [[nodiscard]] static constexpr auto lo32(asmjit::x86::Gp reg) noexcept -> asmjit::x86::Gp { return reg.r32(); }

  [[nodiscard]] static constexpr auto asmjit_arch() noexcept -> asmjit::Arch
  {
    return asmjit::Arch::kX64;
  }
};

}  // namespace vein::codegen
