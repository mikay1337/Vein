#pragma once

#include "basic_execution.hpp"
#include "injector/core/shellcode_compiler.hpp"

namespace insomnia::injector::shellcode
{

  struct ThreadHijackModule
  {
    using Sig = ModuleSignature<void, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "Exectution::ThreadHijack";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("Exectution::ThreadHijack").id();
    }
    using requirements = detail::depends_on<BasicExecutionModule>;
    static auto emit(ShellcodeCompiler& cc, ExecutionContext& ctx) -> Label
    {
      auto fn = cc.new_label();
      cc.bind(fn);
      // =========================================================
      // Save Register
      // =========================================================
      cc.pushfq();
      cc.push(x86::r11);
      cc.push(x86::r10);
      cc.push(x86::r9);
      cc.push(x86::r8);
      cc.push(x86::rdx);
      cc.push(x86::rcx);
      cc.push(x86::rax);

      cc.sub(x86::rsp, 0x60);
      cc.movdqu(x86::ptr(x86::rsp, 0x00), x86::xmm0);
      cc.movdqu(x86::ptr(x86::rsp, 0x10), x86::xmm1);
      cc.movdqu(x86::ptr(x86::rsp, 0x20), x86::xmm2);
      cc.movdqu(x86::ptr(x86::rsp, 0x30), x86::xmm3);
      cc.movdqu(x86::ptr(x86::rsp, 0x40), x86::xmm4);
      cc.movdqu(x86::ptr(x86::rsp, 0x50), x86::xmm5);

      InvokeNode* invoke = nullptr;
      cc.invoke_(Out(invoke), cc.get_module_label<BasicExecutionModule>(), BasicExecutionModule::Sig::get());

      cc.movdqu(x86::xmm0, x86::ptr(x86::rsp, 0x00));
      cc.movdqu(x86::xmm1, x86::ptr(x86::rsp, 0x10));
      cc.movdqu(x86::xmm2, x86::ptr(x86::rsp, 0x20));
      cc.movdqu(x86::xmm3, x86::ptr(x86::rsp, 0x30));
      cc.movdqu(x86::xmm4, x86::ptr(x86::rsp, 0x40));
      cc.movdqu(x86::xmm5, x86::ptr(x86::rsp, 0x50));
      cc.add(x86::rsp, 0x60);
      // =========================================================
      // Restore Register
      // =========================================================
      cc.pop(x86::rax);
      cc.pop(x86::rcx);
      cc.pop(x86::rdx);
      cc.pop(x86::r8);
      cc.pop(x86::r9);
      cc.pop(x86::r10);
      cc.pop(x86::r11);
      cc.popfq();

      // =========================================================
      // Epilogue
      // =========================================================
      auto original_address = cc.new_label();
      cc.jmp(x86::ptr(original_address));
      cc.align(AlignMode::kData, 16);
      cc.bind(original_address);
      cc.embed_uint64(ctx.original_address);
      return fn;
    };
  };

}  // namespace insomnia::injector::shellcode