#pragma once

#include <cstdint>
#include <utility>

#include <asmjit/core.h>
#include <asmjit/x86.h>

#include "vein/codegen/compiler.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

// Calls a function pointer held in a register following the Windows calling
// convention of the target arch:
//   x64: args in rcx, rdx, r8, r9 (+ stack), 32-byte shadow space; caller
//        guarantees rsp is 16-byte aligned on entry (pushes accounted).
//   x86: args pushed right-to-left; the *callee* is expected to be stdcall
//        (NT/Win32 APIs are), so no caller cleanup is emitted. Pass
//        `cdecl_cleanup=true` only for cdecl targets.
// Returns the accumulator register (rax/eax) holding the result.
template <class Traits, class... Args>
auto call_register(Compiler<Traits>& cc, asmjit::x86::Gp target, bool cdecl_cleanup, Args... args) -> asmjit::x86::Gp
{
  auto& a = cc.assembler();
  namespace x86 = asmjit::x86;

  if constexpr (Traits::is_x64)
  {
    const x86::Gp arg_regs[] = {x86::rcx, x86::rdx, x86::r8, x86::r9};
    std::size_t index = 0;
    std::size_t stack_args = 0;
    auto move_arg = [&](auto&& arg) {
      if (index < 4)
      {
        a.mov(arg_regs[index], arg);
        ++index;
      }
      else
      {
        ++stack_args;
      }
    };
    (move_arg(args), ...);
    // Push stack args (5th+) right-to-left so arg5 lands at [rsp+32].
    // We re-walk with a reverse fold:
    {
      std::size_t i = 0;
      auto push_one = [&](auto&& arg) {
        if (i >= 4)
          a.push(arg);
        ++i;
      };
      (push_one(args), ...);
    }
    a.sub(x86::rsp, asmjit::Imm(32));
    a.call(target);
    a.add(x86::rsp, asmjit::Imm(static_cast<std::int32_t>(32 + stack_args * Traits::pointer_size)));
    return x86::rax;
  }
  else
  {
    // Push right-to-left.
    std::size_t index = sizeof...(Args);
    auto push_one = [&](auto&& arg) {
      (void)index;
      a.push(arg);
    };
    (push_one(args), ...);
    a.call(target);
    if (cdecl_cleanup && sizeof...(Args) != 0)
      a.add(x86::esp, asmjit::Imm(static_cast<std::int32_t>(sizeof...(Args) * Traits::pointer_size)));
    return x86::eax;
  }
}

}  // namespace vein::codegen
