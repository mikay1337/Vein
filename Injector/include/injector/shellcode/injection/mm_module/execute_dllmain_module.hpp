#pragma once

#include "InsomniaCore/pe/pe.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/injection/injection_type.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class ExecuteDllMainModule
  {
   public:
    using Sig = ModuleSignature<int, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "ManualMap::ExecuteDllMain";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("ManualMap::ExecuteDllMain").id();
    }
    MODULE_CALL_IMPL(ExecuteDllMainModule);
    static auto emit(ShellcodeCompiler& cc, InjectionContext& ctx) -> Label
    {
      auto* fn = cc.add_func(FuncSignature::build<int, void*>());
      Pe::Pe64File pe(ctx.dll_file_.get_memory_data());

      const auto entry_point = pe.headers().opt()->AddressOfEntryPoint;

      if (entry_point != 0)
      {
        auto pImageBaseLabel = cc.get_shared_label<"pImageBase">();

        auto pImageBase = cc.new_gpz("pImageBase");
        auto pUserData = cc.new_gpz();
        auto pEntryPoint = cc.new_gpz("pEntryPoint");

        cc.mov(pImageBase, x86::ptr(pImageBaseLabel));
        cc.lea(pEntryPoint, x86::ptr(pImageBase, static_cast<int>(entry_point)));
        cc.mov(pUserData, ctx.user_data_);

        detail::invoke<int>(cc, pEntryPoint, pImageBase, DLL_PROCESS_ATTACH, pUserData);
      }

      cc.xor_(x86::eax, x86::eax);
      cc.ret();
      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector
