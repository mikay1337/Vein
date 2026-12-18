#pragma once

#include "basic_execution.hpp"

namespace insomnia::injector::shellcode
{

  struct NtCreateThreadExModule
  {
    using Sig = ModuleSignature<void, void*>;
    
    static auto name() noexcept -> std::string_view
    {
      return "Exectution::NtCreateThreadEx";
    }

    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("Exectution::NtCreateThreadEx").id();
    }

    using requirements = detail::depends_on<BasicExecutionModule>;

    static auto emit(ShellcodeCompiler& cc, ExecutionContext& ctx) -> Label
    {
      auto fn = cc.new_label();
      cc.bind(fn);
      cc.jmp(cc.get_module_label<BasicExecutionModule>());
      cc.align(AlignMode::kData, 8);
      return fn;
    }
  };

}  // namespace insomnia::injector