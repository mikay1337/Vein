#pragma once

#include <cstdint>

#include <asmjit/core.h>
#include <asmjit/x86.h>

#include "vein/codegen/compiler.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"
#include "vein/remote/context.hpp"

namespace vein::codegen
{

inline constexpr Symbol k_symbol_basic_execution = "BasicExecution";
inline constexpr Symbol k_symbol_nt_create_thread_entry = "NtCreateThreadEntry";
inline constexpr Symbol k_symbol_thread_hijack_entry = "ThreadHijackEntry";
inline constexpr Symbol k_symbol_execution_context = "ExecutionContext";

// Absolute memory operand under a segment override (TEB access):
// x86 `mov r32, fs:[disp]`, x64 `mov r64, gs:[disp]`.
template <class Traits>
inline auto teb_mem(std::uint32_t extra_offset, std::uint32_t size) -> asmjit::x86::Mem
{
  auto mem = asmjit::x86::Mem(static_cast<std::uint64_t>(Traits::teb_offset + extra_offset), size);
  if constexpr (Traits::is_x64)
    mem.set_segment(asmjit::x86::gs);
  else
    mem.set_segment(asmjit::x86::fs);
  return mem;
}

// ---------------------------------------------------------------------------
// BasicExecutionModule: the workhorse stub body.
//
// Entered with the remote context pointer in the accumulator argument
// register (rcx on x64, eax on x86) by the thin entry thunks below.
//   1. state = Executing
//   2. result = routine(argument)   [routine: Ptr __stdcall(Ptr)]
//   3. win32_error = TEB LastErrorValue
//   4. state = Finished (written last, after every other field)
//   5. returns the routine result in rax/eax
//
// The context block is embedded RW data; the host patches
// routine/argument/original_address after deployment. No host address is
// ever baked into the RX code page.
// ---------------------------------------------------------------------------
template <class Traits>
struct BasicExecutionModule
{
  using requirements = depends_on<>;
  static constexpr auto symbol = Symbol("BasicExecution");

  static constexpr std::uint32_t kOffState = 0x00;
  static constexpr std::uint32_t kOffWin32Error = 0x08;
  static constexpr std::uint32_t kOffRoutine = 0x10;
  static constexpr std::uint32_t kOffArgument = Traits::is_x64 ? 0x18 : 0x14;
  static constexpr std::uint32_t kOffResult = Traits::is_x64 ? 0x20 : 0x18;

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;

    auto ctx_label = cc.template embed_data<remote::RemoteExecutionContext<Traits>>(
        remote::RemoteExecutionContext<Traits>{});
    cc.register_symbol_public(k_symbol_execution_context.value(), k_symbol_execution_context.text(), ctx_label);

    auto label = a.new_label();
    a.bind(label);

    if constexpr (Traits::is_x64)
    {
      a.push(x86::rbx);
      a.push(x86::rsi);
      a.push(x86::rdi);
      a.push(x86::r12);
      a.push(x86::r13);
      a.push(x86::r14);
      a.push(x86::r15);
      // Entry rsp%16==8; 7 pushes (56B) leave rsp%16==0. `sub rsp,32`
      // (shadow space) keeps rsp%16==0 at `call`, per the Win64 ABI.
      // NOTE: sub 40 here would MISALIGN (0-8==8) -- survivable for simple
      // callees, fatal for aligned-SSE users like LoadLibraryW.
      a.mov(x86::rbx, x86::rcx);  // ctx
      a.mov(x86::byte_ptr(x86::rbx, static_cast<int32_t>(kOffState)), asmjit::Imm(1));
      a.mov(x86::rsi, x86::qword_ptr(x86::rbx, static_cast<int32_t>(kOffRoutine)));
      a.mov(x86::rcx, x86::qword_ptr(x86::rbx, static_cast<int32_t>(kOffArgument)));
      a.sub(x86::rsp, asmjit::Imm(32));
      a.call(x86::rsi);
      a.add(x86::rsp, asmjit::Imm(32));
      a.mov(x86::qword_ptr(x86::rbx, static_cast<int32_t>(kOffResult)), x86::rax);
      a.mov(x86::eax, teb_mem<Traits>(Traits::teb_last_error_offset, 4));
      a.mov(x86::dword_ptr(x86::rbx, static_cast<int32_t>(kOffWin32Error)), x86::eax);
      a.mov(x86::byte_ptr(x86::rbx, static_cast<int32_t>(kOffState)), asmjit::Imm(2));
      a.pop(x86::r15);
      a.pop(x86::r14);
      a.pop(x86::r13);
      a.pop(x86::r12);
      a.pop(x86::rdi);
      a.pop(x86::rsi);
      a.pop(x86::rbx);
      a.ret();
    }
    else
    {
      a.push(x86::ebp);
      a.mov(x86::ebp, x86::esp);
      a.push(x86::ebx);
      a.push(x86::esi);
      a.push(x86::edi);
      a.mov(x86::ebx, x86::eax);  // ctx
      a.mov(x86::byte_ptr(x86::ebx, static_cast<int32_t>(kOffState)), asmjit::Imm(1));
      a.mov(x86::esi, x86::dword_ptr(x86::ebx, static_cast<int32_t>(kOffRoutine)));
      a.mov(x86::ecx, x86::dword_ptr(x86::ebx, static_cast<int32_t>(kOffArgument)));
      a.push(x86::ecx);
      a.call(x86::esi);
      // Routine convention is stdcall (ret 4): the callee cleaned its
      // argument. M4 injection routines are emitted stdcall; the engine
      // documents this contract for every routine it plugs in.
      a.mov(x86::dword_ptr(x86::ebx, static_cast<int32_t>(kOffResult)), x86::eax);
      a.mov(x86::eax, teb_mem<Traits>(Traits::teb_last_error_offset, 4));
      a.mov(x86::dword_ptr(x86::ebx, static_cast<int32_t>(kOffWin32Error)), x86::eax);
      a.mov(x86::byte_ptr(x86::ebx, static_cast<int32_t>(kOffState)), asmjit::Imm(2));
      a.pop(x86::edi);
      a.pop(x86::esi);
      a.pop(x86::ebx);
      a.pop(x86::ebp);
      a.ret();
    }
    return label;
  }
};

// ---------------------------------------------------------------------------
// NtCreateThreadEntryModule: thread start routine for NtCreateThreadEx.
//
// The OS calls `void* WINAPI f(void*)` (stdcall on x86, Win64 on x64); the
// supplied argument is ignored and the embedded context pointer is passed
// to BasicExecutionModule instead. Return value = thread exit code.
// ---------------------------------------------------------------------------
template <class Traits>
struct NtCreateThreadEntryModule
{
  using requirements = depends_on<BasicExecutionModule<Traits>>;
  static constexpr auto symbol = Symbol("NtCreateThreadEntry");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;
    auto label = a.new_label();
    a.bind(label);
    auto basic = *cc.get_symbol(BasicExecutionModule<Traits>::symbol);
    auto ctx_label = *cc.get_symbol(k_symbol_execution_context);

    if constexpr (Traits::is_x64)
    {
      // Thread start arrives with rsp%16==8. `sub rsp,40` makes rsp%16==0
      // at `call` (shadow space + alignment pad), as required by Win64.
      a.lea(x86::rcx, x86::ptr(ctx_label));
      a.sub(x86::rsp, asmjit::Imm(40));
      a.call(basic);
      a.add(x86::rsp, asmjit::Imm(40));
      a.ret();
    }
    else
    {
      // eax = context ptr; call (not tail-jmp) so Basic's plain `ret`
      // returns here, then `ret 4` satisfies the stdcall thread-start ABI.
      a.lea(x86::eax, x86::ptr(ctx_label));
      a.call(basic);
      a.ret(asmjit::Imm(4));
    }
    return label;
  }
};

// ---------------------------------------------------------------------------
// ThreadHijackEntryModule: victim RIP/EIP is redirected here.
//
// Saves the full integer state + flags, runs BasicExecutionModule, restores
// state (including the FXSAVE image) and jumps to the original address
// stored in the context.
//
// FXSAVE alignment: the fxsave image must be 16-byte aligned. Rather than
// counting pushes, the stub realigns rsp explicitly:
//   and   rsp, -16        ; rsp = aligned base (saved in rbp)
//   sub   rsp, 0x200      ; fxsave scratch lives at [rsp..rsp+0x1FF]
//   mov   [rsp+0x..],..   ; rbp / flags / GP state preserved in the 0x50
//                         ; bytes BELOW... (no: GP state is pushed first,
//                         ; see sequence below)
//
// Sequence (x64):
//   pushfq; push rax..r15 (15 regs)      ; GP state on the victim stack
//   mov rbp, rsp                          ; frame anchor via r14 (preserved)
//   and rsp, -16                          ; realign for fxsave
//   sub rsp, 0x200                        ; scratch
//   fxsave64 [rsp]
//   lea rcx, [ctx]; call BasicExecution
//   fxrstor64 [rsp]
//   mov rsp, r14                          ; back to the pushed GP state
//   pop r15..rax; popfq
//   jmp qword [rip+original_address]
// (r14 itself is among the pushed registers, so it is restored by the pops
// before use; the anchor copy is taken before realignment.)
//
// Sequence (x86) mirrors this with pushfd / eax..ebp and fxsave (no 64).
//
// Note on YMM: FXSAVE covers x87 + SSE. Upper YMM state is preserved
// implicitly because the hijacked thread is suspended and none of the M3/M4
// stub routines touch YMM registers; the context xsave_area is reserved
// for a future XCR0-aware XSAVE path.
// ---------------------------------------------------------------------------
template <class Traits>
struct ThreadHijackEntryModule
{
  using requirements = depends_on<BasicExecutionModule<Traits>>;
  static constexpr auto symbol = Symbol("ThreadHijackEntry");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;
    auto label = a.new_label();
    a.bind(label);
    auto basic = *cc.get_symbol(BasicExecutionModule<Traits>::symbol);
    auto ctx_label = *cc.get_symbol(k_symbol_execution_context);
    constexpr std::uint32_t kOffOriginal = Traits::is_x64 ? 0x28 : 0x1C;

    if constexpr (Traits::is_x64)
    {
      a.pushfq();
      a.push(x86::rax);
      a.push(x86::rbx);
      a.push(x86::rcx);
      a.push(x86::rdx);
      a.push(x86::rsi);
      a.push(x86::rdi);
      a.push(x86::r8);
      a.push(x86::r9);
      a.push(x86::r10);
      a.push(x86::r11);
      a.push(x86::r12);
      a.push(x86::r13);
      a.push(x86::r14);
      a.push(x86::r15);
      // Anchor: r14 := rsp (top of the pushed GP state). r14's saved value
      // sits on the stack and is restored by the pop sequence below; the
      // anchor copy itself only lives in the register until then.
      a.mov(x86::r14, x86::rsp);
      a.and_(x86::rsp, asmjit::Imm(-16));
      a.sub(x86::rsp, asmjit::Imm(0x200));  // fxsave scratch, 16-byte aligned
      a.fxsave64(x86::ptr(x86::rsp));
      // rsp%16==0 here; BasicExecution aligns internally before its calls,
      // but entering it with a 0-mod-16 rsp means its `call` is misaligned
      // for IT (it expects the standard entry rsp%16==8). Push one slot so
      // Basic sees a normal call frame.
      a.sub(x86::rsp, asmjit::Imm(8));
      a.lea(x86::rcx, x86::ptr(ctx_label));
      a.call(basic);
      a.add(x86::rsp, asmjit::Imm(8));
      a.fxrstor64(x86::ptr(x86::rsp));
      a.mov(x86::rsp, x86::r14);
      a.pop(x86::r15);
      a.pop(x86::r14);
      a.pop(x86::r13);
      a.pop(x86::r12);
      a.pop(x86::r11);
      a.pop(x86::r10);
      a.pop(x86::r9);
      a.pop(x86::r8);
      a.pop(x86::rdi);
      a.pop(x86::rsi);
      a.pop(x86::rdx);
      a.pop(x86::rcx);
      a.pop(x86::rbx);
      a.pop(x86::rax);
      a.popfq();
      a.jmp(x86::qword_ptr(ctx_label, static_cast<int32_t>(kOffOriginal)));
    }
    else
    {
      a.pushfd();
      a.push(x86::eax);
      a.push(x86::ebx);
      a.push(x86::ecx);
      a.push(x86::edx);
      a.push(x86::esi);
      a.push(x86::edi);
      a.push(x86::ebp);
      // Anchor in ebp (its saved value is the last pop before popfd).
      a.mov(x86::ebp, x86::esp);
      a.and_(x86::esp, asmjit::Imm(-16));
      a.sub(x86::esp, asmjit::Imm(0x200));
      a.fxsave(x86::ptr(x86::esp));
      a.lea(x86::eax, x86::ptr(ctx_label));
      a.call(basic);
      a.fxrstor(x86::ptr(x86::esp));
      a.mov(x86::esp, x86::ebp);
      a.pop(x86::ebp);
      a.pop(x86::edi);
      a.pop(x86::esi);
      a.pop(x86::edx);
      a.pop(x86::ecx);
      a.pop(x86::ebx);
      a.pop(x86::eax);
      a.popfd();
      a.jmp(x86::dword_ptr(ctx_label, static_cast<int32_t>(kOffOriginal)));
    }
    return label;
  }
};

}  // namespace vein::codegen
