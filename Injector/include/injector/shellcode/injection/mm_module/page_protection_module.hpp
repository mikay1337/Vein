#pragma once

#include "InsomniaCore/pe/pe.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/injection/injection_type.hpp"
#include "injector/shellcode/module/nt_protect_module.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class PageProtectionModule
  {
   public:
    using Sig = ModuleSignature<int, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "ManualMap::PageProtection";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("ManualMap::PageProtection").id();
    }
    using requirements = detail::depends_on<NtProtectModule>;
    MODULE_CALL_IMPL(PageProtectionModule);

    static auto emit(ShellcodeCompiler& cc, InjectionContext& ctx) -> Label
    {
      auto* fn = cc.add_func(FuncSignature::build<int, void*>());
      auto pVirtualProtect = cc.get_module_label<NtProtectModule>();
      auto pImageBase = cc.new_gpz("pImageBase");
      cc.mov(pImageBase, x86::ptr(cc.get_shared_label<"pImageBase">()));
      Pe::Pe64File pe(ctx.dll_file_.get_memory_data());

      for (const auto& sec : pe.sections())
      {
        if (sec.Misc.VirtualSize == 0)
          continue;

        // 1. Tentukan Proteksi berdasarkan Karakteristik Section
        uint32_t protect = PAGE_NOACCESS;

        const bool readable = (sec.Characteristics & IMAGE_SCN_MEM_READ) != 0;
        const bool writable = (sec.Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        const bool executable = (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;

        if (executable)
        {
          if (readable && writable)
            protect = PAGE_EXECUTE_READWRITE;
          else if (readable)
            protect = PAGE_EXECUTE_READ;
          else
            protect = PAGE_EXECUTE;
        }
        else
        {
          if (readable && writable)
            protect = PAGE_READWRITE;
          else if (readable)
            protect = PAGE_READONLY;
          else
            protect = PAGE_NOACCESS;
        }

        // 2. Siapkan Argumen untuk VirtualProtect
        // BOOL VirtualProtect(LPVOID lpAddress, SIZE_T dwSize, uint32_t flNewProtect, Puint32_t
        // lpflOldProtect)
        auto target_addr = cc.new_gpz("target_addr");
        cc.lea(target_addr, ptr(pImageBase, static_cast<int>(sec.VirtualAddress)));

        auto old_protect_buffer = cc.new_stack(8, 8);  // Alokasi 4 byte di stack untuk lpflOldProtect
        auto old_protect_ptr = cc.new_gpz();
        cc.lea(old_protect_ptr, old_protect_buffer);
        detail::invoke<bool>(cc, pVirtualProtect, target_addr, (size_t)sec.Misc.VirtualSize, protect,
                             old_protect_ptr);
      }

      // 3. Proteksi Header (Biasanya Read-Only)
      auto header_old_buffer = cc.new_stack(8, 8);
      auto header_old_ptr = cc.new_gpz();
      cc.lea(header_old_ptr, header_old_buffer);
      detail::invoke<bool>(cc, pVirtualProtect, pImageBase, pe.headers().opt()->SizeOfHeaders, PAGE_READONLY,
                           header_old_ptr);

      cc.xor_(x86::eax, x86::eax);
      cc.ret();
      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector::shellcode
