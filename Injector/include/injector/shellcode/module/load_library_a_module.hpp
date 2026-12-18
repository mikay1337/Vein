#pragma once

#include "injector/core/shellcode_compiler.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class LoadLibraryAModule
  {
   public:
    using Sig = ModuleSignature<HMODULE, LPCSTR>;
    static auto name() noexcept -> std::string_view
    {
      return "LoadLibraryA";
    }

    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("LoadLibraryA").id();
    }

    MODULE_CALL_IMPL(LoadLibraryAModule);

    static auto emit(ShellcodeCompiler& cc) -> Label
    {
      auto load_library_a = LI_FN(LoadLibraryA).safe_cached();
      if (load_library_a == nullptr)
        throw std::runtime_error("failed get LoadLibraryA address");
      auto* fn = cc.add_func(Sig::get());
      auto lib_name = cc.new_gpz("lpLibFileName");
      fn->set_arg(0, lib_name);

      auto load_library = cc.new_gpz();
      cc.mov(load_library, imm(load_library_a));
      auto ret = detail::invoke<void*>(cc, load_library_a, lib_name);

      cc.ret(ret);
      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector