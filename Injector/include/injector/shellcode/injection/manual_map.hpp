#pragma once

#include "mm_module/exception_module.hpp"
#include "mm_module/execute_dllmain_module.hpp"
#include "mm_module/handle_tls_module.hpp"
#include "mm_module/initialize_cookie_module.hpp"
#include "mm_module/load_import_module.hpp"
#include "mm_module/map_section_module.hpp"
#include "mm_module/page_protection_module.hpp"
#include "mm_module/reloc_module.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;

  class ManualMap
  {
   public:
    using Sig = ModuleSignature<int, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "ManualMap";
    }

    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("ManualMap").id();
    }

    using requirements =
       detail::depends_on<MapSectionModule, RelocModule, IntiliazeCookieModule, LoadImportModule,
                          PageProtectionModule, ExceptionModule, HandleTlsModule, ExecuteDllMainModule>;


    MODULE_CALL_IMPL(ManualMap);

    static auto emit(ShellcodeCompiler& cc, InjectionContext& ctx) -> Label
    {
      auto module_sig = FuncSignature::build<int, void*>();
      auto* fn = cc.add_func(module_sig);

      auto pParam = cc.new_gpz("pParam");
      auto ret = cc.new_gp32("ret");
      fn->set_arg(0, pParam);
      auto L_fail_end = cc.new_label();

      call_impl(requirements{}, cc, L_fail_end);

      cc.xor_(ret, ret);
      cc.ret(ret);
      cc.bind(L_fail_end);
      cc.mov(ret, -1);
      // cc.jmp(L_cleanup);
      cc.ret(ret);
      return fn->label();
    }

   private:
    template <typename... Module>
    static auto call_impl(detail::depends_on<Module...>, ShellcodeCompiler& cc, asmjit::Label& L_fail)
    {
      (
          [&]
          {
            auto result = Module::call(cc, Imm(0));
            cc.test(result, result);
            cc.jnz(L_fail);
          }(),
          ...);
    }
  };
}  // namespace insomnia::injector::shellcode