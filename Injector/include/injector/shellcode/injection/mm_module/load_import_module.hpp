#pragma once

#include "InsomniaCore/pe/pe.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/injection/injection_type.hpp"
#include "injector/shellcode/module/load_library_a_module.hpp"
#include "injector/shellcode/module/module_get_proc_address.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class LoadImportModule
  {
   public:
    using Sig = ModuleSignature<int, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "ManualMap::LoadImport";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("ManualMap::LoadImport").id();
    }
    MODULE_CALL_IMPL(LoadImportModule);
    using requirements = detail::depends_on<LoadLibraryAModule, GetProcAddressModule>;

    static auto emit(ShellcodeCompiler& cc, InjectionContext& ctx) -> Label
    {
      auto* fn = cc.add_func(Sig::get());
      Pe::Pe64File pe(ctx.dll_file_.get_memory_data());
      auto pImageBaseLabel = cc.get_shared_label<"pImageBase">();
      auto pImageBase = cc.new_gpz("pImageBase");
      cc.mov(pImageBase, x86::qword_ptr(pImageBaseLabel));

      for (const auto& import : pe.imports())
      {
        auto lib_name = std::span<const std::uint8_t>(reinterpret_cast<const uint8_t*>(import.libName()),
                                                      strlen(import.libName()) + 1);
        auto dll_name_label = cc.embed_data(import.libName(), strlen(import.libName()) + 1);
        auto dll_name = cc.new_gpz("dll_name");
        cc.lea(dll_name, x86::ptr(dll_name_label));

        auto hmodule = LoadLibraryAModule::call(cc, dll_name);

        auto iat_rva = import.descriptor()->FirstThunk;
        int entry_index = 0;

        for (const auto& entry : import)
        {
          auto arg_get_proc = cc.new_gpz("arg_get_proc");

          if (entry.type() == Pe::ImportType::Name)
          {
            auto name_ptr_label = cc.embed_data(entry.name()->Name, strlen(entry.name()->Name) + 1);
            cc.lea(arg_get_proc, x86::ptr(name_ptr_label));
          }
          else
          {
            cc.mov(arg_get_proc, static_cast<int64_t>(entry.ordinal()));
          }

          auto proc_result = GetProcAddressModule::call(cc, hmodule, arg_get_proc);
          cc.mov(x86::qword_ptr(pImageBase, static_cast<int>(iat_rva) + (entry_index * 8)), proc_result);

          entry_index++;
        }
      }

      cc.xor_(x86::eax, x86::eax);
      cc.ret();
      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector::shellcode
