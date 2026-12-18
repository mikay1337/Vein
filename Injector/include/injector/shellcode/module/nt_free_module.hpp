#pragma once

#include "injector/core/shellcode_compiler.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class NtFreeModule
  {
   public:
    using Sig = ModuleSignature<LONG, void*, std::size_t, DWORD>;
    static auto name() noexcept -> std::string_view
    {
      return "NtFreeModule";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("NtFreeModule");
    }
    MODULE_CALL_IMPL(NtFreeModule);
    static auto emit(ShellcodeCompiler& cc) -> Label
    {
      auto virtual_free = LI_FN(NtFreeVirtualMemory).in_cached(LI_MODULE("ntdll.dll").cached());
      auto nt_free_sig = FuncSignature::build<NTSTATUS, HANDLE, PVOID*, PSIZE_T, ULONG>();

      auto* fn = cc.add_func(Sig::get());

      auto lpAddress = cc.new_gpz("lpAddress");
      auto dwSize = cc.new_gpz("dwSize");
      auto flFreeType = cc.new_gp32("flFreeType");

      fn->set_arg(0, lpAddress);
      fn->set_arg(1, dwSize);
      fn->set_arg(2, flFreeType);

      // Alokasi Stack: 8 (BaseAddress) + 8 (RegionSize) = 16 byte
      auto stack = cc.new_stack(16, 8);
      auto pBaseAddr = cc.new_gpz("pBaseAddr_ptr");
      auto pRegSize = cc.new_gpz("pRegSize_ptr");
      cc.lea(pBaseAddr, stack);
      cc.lea(pRegSize, x86::ptr(pBaseAddr, 8));

      // Isi nilai awal ke stack
      cc.mov(x86::qword_ptr(pBaseAddr), lpAddress);
      cc.mov(x86::qword_ptr(pRegSize), dwSize);

      auto ret = cc.new_gp32("status");
      auto nt_func_addr = cc.new_gpz("nt_func_addr");
      cc.mov(nt_func_addr, imm(virtual_free));

      InvokeNode* invokeNode = nullptr;
      cc.invoke(Out(invokeNode), nt_func_addr, nt_free_sig);

      invokeNode->set_arg(0, imm(static_cast<int64_t>(-1)));  // NtCurrentProcess
      invokeNode->set_arg(1, pBaseAddr);
      invokeNode->set_arg(2, pRegSize);
      invokeNode->set_arg(3, flFreeType);
      invokeNode->set_ret(0, ret);

      cc.ret(ret);
      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector::shellcode
