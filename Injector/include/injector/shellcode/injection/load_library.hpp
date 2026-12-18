
#pragma once

#include <span>
#include <string>

#include "injector/utility/exception.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/injection/injection_type.hpp"

namespace insomnia::injector::shellcode
{
  class LoadLibraryModule
  {
   public:
    using Sig = ModuleSignature<void*, void*>;
    static auto name() -> std::string_view
    {
      return "LoadLibraryExW";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("LoadLibraryExW").id();
    }

    MODULE_CALL_IMPL(LoadLibraryModule);

    static auto emit(ShellcodeCompiler& cc, InjectionContext& ctx) -> Label
    {
      auto file_path = to_file_path(ctx);

      auto* fn = cc.add_func(Sig::get());
      auto load_library_ex_w = LI_FN(LoadLibraryExW).safe_cached();
      if (load_library_ex_w == nullptr)
        throw std::runtime_error("failed get LoadLibraryExW address");
      auto lib_name = cc.new_gpz("lpLibFileName");
      cc.lea(lib_name, x86::ptr(cc.embed_data(file_path.c_str(), (file_path.length() * sizeof(wchar_t)) + 3)));
      auto ret = detail::invoke<void*>(cc, load_library_ex_w, lib_name, 0i64, 0);

      cc.ret(ret);
      cc.end_func();
      return fn->label();
    }

   private:
    static auto to_file_path(InjectionContext& ctx) -> std::wstring
    {
      if (ctx.dll_file_.is_file())
        return ctx.dll_file_.get_filepath().wstring();

      throw injector_exception("invalid dll file");
      
    }
  };
}  // namespace insomnia::injector::shellcode