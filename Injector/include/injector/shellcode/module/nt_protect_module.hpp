#pragma once

#include "injector/core/shellcode_compiler.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class NtProtectModule
  {
   public:
    using Sig = ModuleSignature<NTSTATUS, PVOID, SIZE_T, DWORD, PDWORD>;
    static auto name() noexcept -> std::string_view
    {
      return "NtProtect";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("NtProtect").id();
    }
    MODULE_CALL_IMPL(NtProtectModule);
    static auto emit(ShellcodeCompiler& cc) -> Label
    {
      auto virtual_protect = LI_FN(NtProtectVirtualMemory).in_cached(LI_MODULE("ntdll.dll").cached());
      // NTSTATUS NtProtectVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG)
      auto nt_prot_sig = FuncSignature::build<NTSTATUS, HANDLE, PVOID*, PSIZE_T, ULONG, PULONG>();

      auto* fn = cc.add_func(Sig::get());

      auto lpAddress = cc.new_gpz("lpAddress");
      auto dwSize = cc.new_gpz("dwSize");
      auto flNewProt = cc.new_gp32("flNewProt");
      auto lpflOldProtect = cc.new_gpz("lpflOldProtect");

      fn->set_arg(0, lpAddress);
      fn->set_arg(1, dwSize);
      fn->set_arg(2, flNewProt);
      fn->set_arg(3, lpflOldProtect);

      // Alokasi Stack: 8 (BaseAddress) + 8 (RegionSize) + 4 (OldProtect) = 20 byte
      auto stack = cc.new_stack(24, 8);  // Dibulatkan ke 24 agar aligned 8-byte

      auto pBaseAddr = cc.new_gpz("pBaseAddr_ptr");
      auto pRegSize = cc.new_gpz("pRegSize_ptr");
      auto pOldProt = cc.new_gpz("pOldProt_ptr");
      cc.lea(pBaseAddr, stack);
      cc.lea(pRegSize, x86::ptr(pBaseAddr, 8));
      cc.lea(pOldProt, x86::ptr(pBaseAddr, 16));

      // Isi nilai awal ke stack
      cc.mov(x86::qword_ptr(pBaseAddr), lpAddress);
      cc.mov(x86::qword_ptr(pRegSize), dwSize);

      auto ret = cc.new_gp32("status");
      auto nt_func_addr = cc.new_gpz("nt_func_addr");
      cc.mov(nt_func_addr, imm(virtual_protect));

      InvokeNode* invokeNode = nullptr;
      cc.invoke(Out(invokeNode), nt_func_addr, nt_prot_sig);

      invokeNode->set_arg(0, imm(NtCurrentProcess()));  // NtCurrentProcess
      invokeNode->set_arg(1, pBaseAddr);
      invokeNode->set_arg(2, pRegSize);
      invokeNode->set_arg(3, flNewProt);
      invokeNode->set_arg(4, pOldProt);
      invokeNode->set_ret(0, ret);

      auto L_is_empty = cc.new_label();
      cc.test(lpflOldProtect, lpflOldProtect);
      cc.jz(L_is_empty);
      cc.mov(flNewProt, x86::dword_ptr(pOldProt));
      cc.mov(x86::dword_ptr(lpflOldProtect), flNewProt);
      cc.bind(L_is_empty);

      cc.ret(ret);
      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector
