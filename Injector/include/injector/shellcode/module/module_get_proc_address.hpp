#pragma once

#include "injector/core/shellcode_compiler.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class GetProcAddressModule
  {
   public:
    using Sig = ModuleSignature<void*, void*, LPCSTR>;
    static auto name() noexcept -> std::string_view
    {
      return "GetProcAddress";
    }

    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("GetProcAddress").id();
    }
    MODULE_CALL_IMPL(GetProcAddressModule);

    static auto emit(ShellcodeCompiler& cc) -> Label
    {
      auto get_proc_address = LI_FN(GetProcAddress).safe_cached();
      if (get_proc_address == nullptr)
        throw std::runtime_error("failed get GetProcAddress address");

      auto* fn = cc.add_func(Sig::get());
      auto module_name = cc.new_gpz("hModule");
      auto proc_name = cc.new_gpz("lpProcName");

      fn->set_arg(0, module_name);
      fn->set_arg(1, proc_name);

      auto get_proc_address_node = cc.new_gpz();
      cc.mov(get_proc_address_node, imm(get_proc_address));
      auto ret = detail::invoke<void*>(cc, get_proc_address, module_name, proc_name);
      cc.ret(ret);
      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector::shellcode