#pragma once

#include "injector/core/shellcode_compiler.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class NtAllocModule
  {
   public:
    using Sig = ModuleSignature<void*, PVOID, SIZE_T, DWORD, DWORD>;
    static auto name() noexcept -> std::string_view
    {
      return "NtAlloc";
    }

    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("NtAlloc").id();
    }

    MODULE_CALL_IMPL(NtAllocModule);

    static auto emit(ShellcodeCompiler& cc) -> Label
    {
      auto nt_alloc = LI_FN(NtAllocateVirtualMemory).in_cached(LI_MODULE("ntdll.dll").cached());

      // 1. Signature yang benar untuk NtAllocateVirtualMemory
      // NTSTATUS (HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG)
      // auto nt_alloc_sig = FuncSignature::build<NTSTATUS, HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG,
      // ULONG>();
      auto* fn = cc.add_func(Sig::get());

      auto lpAddress = cc.new_gpz("lpAddress");
      auto dwSize = cc.new_gpz("dwSize");
      auto flAllocType = cc.new_gp32("flAllocType");
      auto flProtect = cc.new_gp32("flProtect");
      auto result = cc.new_gpz("result");

      fn->set_arg(0, lpAddress);
      fn->set_arg(1, dwSize);
      fn->set_arg(2, flAllocType);
      fn->set_arg(3, flProtect);

      // 2. Siapkan Buffer di Stack untuk PVOID* dan PSIZE_T
      // Kita butuh 2 slot 64-bit (16 byte total)
      auto stack = cc.new_stack(16, 8);
      auto pBaseAddress = cc.new_gpz("pBaseAddress");
      auto pRegionSize = cc.new_gpz("pRegionSize");

      // Isi nilai ke stack
      cc.lea(pBaseAddress, stack);
      cc.lea(pRegionSize, ptr(pBaseAddress, 8));
      cc.mov(x86::qword_ptr(pBaseAddress), lpAddress);
      cc.mov(x86::qword_ptr(pRegionSize), dwSize);

      // 3. Invoke NtAllocateVirtualMemory

      auto nt_result = detail::invoke<void*>(cc, nt_alloc,
                                             imm(NtCurrentProcess()),  // hProcess
                                             pBaseAddress,             // BaseAddress (PVOID*)
                                             imm(0i64),                // ZeroBits
                                             pRegionSize,              // RegionSize (PSIZE_T)
                                             flAllocType,              // AllocationType
                                             flProtect                 // Protect
      );

      auto L_fail = cc.new_label();
      cc.test(nt_result, nt_result);
      cc.jl(L_fail);

      // 4. Kembalikan hasil ke wrapper
      cc.lea(pBaseAddress, stack);
      cc.mov(result, x86::qword_ptr(pBaseAddress));

      cc.ret(result);
      cc.bind(L_fail);
      cc.xor_(result, result);
      cc.ret(result);
      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector::shellcode