#pragma once

#include <cstddef>

#include "injector/execution/executor.hpp"
#include "injector/core/shellcode_compiler.hpp"

namespace insomnia::injector::shellcode
{
  struct BasicExecutionModule
  {
    using Sig = ModuleSignature<int, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "Execution::BasicExecution";
    }

    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("Execution::BasicExecution").id();
    }

    static auto emit(ShellcodeCompiler& cc, ExecutionContext& ctx) -> Label
    {
       
      auto ctx_label = cc.embed_data<"ExecutionContext">(&ctx, sizeof(ctx));

      auto* fn = cc.add_func(Sig::get());
      auto teb = cc.new_gpz();
      auto orginalThreadId = cc.new_gp32();

      // =========================================================
      // TEB = gs:[0x30]
      // =========================================================
      {
        auto teb_ptr = x86::ptr(0x30);
        teb_ptr.set_segment(x86::gs);
        cc.mov(teb, teb_ptr);
      }

      // =========================================================
      // state = Executing
      // =========================================================
      cc.mov(x86::byte_ptr(ctx_label, offsetof(ExecutionContext, state)), Imm(ExecutionState::Executing));

      // =========================================================
      // Fake Thread ID (optional)
      // =========================================================
      if (ctx.fake_thread_id != 0)
      {
        cc.mov(orginalThreadId, x86::dword_ptr(teb, offsetof(TEB, ClientId.UniqueThread)));
        cc.mov(x86::dword_ptr(teb, offsetof(TEB, ClientId.UniqueThread)), imm(ctx.fake_thread_id));
      }

      auto routine_fn = cc.new_gpz();
      auto routine_arg = cc.new_gpz();
      cc.mov(routine_fn, ctx.shellcode_entry);
      cc.mov(routine_arg, ctx.argument);

      auto result = detail::invoke<int>(cc, routine_fn, routine_arg);

      // =========================================================
      // LastError = gs:[TEB+0x68]
      // =========================================================
      {
        auto win32_err = cc.new_gpz();
        cc.mov(win32_err, x86::dword_ptr(teb, offsetof(TEB, LastErrorValue)));
        cc.mov(x86::dword_ptr(ctx_label, offsetof(ExecutionContext, win32_error)), win32_err);
      }

      // =========================================================
      // Restore Thread ID
      // =========================================================
      if (ctx.fake_thread_id != 0)
      {
        cc.mov(x86::dword_ptr(teb, offsetof(TEB, ClientId.UniqueThread)), orginalThreadId);
      }

      // =========================================================
      // state = ExecutionFinished
      // =========================================================
      cc.mov(x86::byte_ptr(ctx_label, offsetof(ExecutionContext, state)),
             Imm(static_cast<int>(ExecutionState::ExecutionFinished)));

      cc.ret(result);
      cc.end_func();
      return fn->label();
    }
  };

}  // namespace insomnia::injector