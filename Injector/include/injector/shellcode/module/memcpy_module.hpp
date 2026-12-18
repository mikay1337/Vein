#pragma once

#include "injector/core/shellcode_compiler.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class MemcpyModule
  {
   public:
    using Sig = ModuleSignature<void*, void*, void*, size_t>;
    static auto name() noexcept -> std::string_view
    {
      return "memcpy";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("memcpy").id();
    }

    MODULE_CALL_IMPL(MemcpyModule)

    static auto emit(ShellcodeCompiler& cc) -> Label
    {
      auto* fn = cc.add_func(Sig::get());

      x86::Gp dest = cc.new_gpz("dest");
      x86::Gp src = cc.new_gpz("src");
      x86::Gp count = cc.new_gpz("count");
      x86::Gp i = cc.new_gpz("i");

      fn->set_arg(0, dest);
      fn->set_arg(1, src);
      fn->set_arg(2, count);

      Label L_Loop = cc.new_label();
      Label L_Remainder = cc.new_label();
      Label L_End = cc.new_label();
      constexpr auto step = 16;

      // Inisialisasi index

      cc.xor_(i, i);

      // --- LOOP UTAMA (Vectorized) ---

      cc.cmp(count, step);
      cc.jl(L_Remainder);
      cc.bind(L_Loop);
      auto reg = cc.new_xmm();
      cc.movdqu(reg, x86::ptr(src, i));
      cc.movdqu(x86::ptr(dest, i), reg);
      cc.add(i, step);
      cc.mov(x86::rax, count);
      cc.sub(x86::rax, i);
      cc.cmp(x86::rax, step);
      cc.jge(L_Loop);

      // --- REMAINDER (Byte by Byte) ---

      cc.bind(L_Remainder);
      cc.cmp(i, count);
      cc.jge(L_End);
      Label L_ByteLoop = cc.new_label();
      cc.bind(L_ByteLoop);

      {
        x86::Gp tmp = cc.new_gpz();
        cc.movzx(tmp, x86::byte_ptr(src, i));
        cc.mov(x86::byte_ptr(dest, i), tmp.r8());
        cc.inc(i);
        cc.cmp(i, count);
        cc.jl(L_ByteLoop);
      }

      cc.bind(L_End);
      cc.ret(dest);
      cc.end_func();

      return fn->label();
    }
  };
}  // namespace insomnia::injector::shellcode
