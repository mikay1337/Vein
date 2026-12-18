#pragma once
#include "InsomniaCore/pe/pe.hpp"
#include "InsomniaCore/utility/signature_finder.hpp"
#include "injector/core/shellcode_compiler.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;

  class LdrpTlsListModule
  {
   public:
    using Sig = ModuleSignature<void*>;
    static auto name() noexcept -> std::string_view
    {
      return "LdrpTlsList";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("LdrpTlsList").id();
    }
    MODULE_CALL_IMPL(LdrpTlsListModule);

    static auto emit(ShellcodeCompiler& cc) -> Label
    {
      auto* ntdll_module = reinterpret_cast<uint8_t*>(LI_MODULE("ntdll.dll").get());

      Pe::Pe64Module pe(ntdll_module);
      auto it_text = std::ranges::find_if(pe.sections(), [](const Pe::ImageSectionHeader& sec)
                                          { return std::string_view(sec.Name) == ".text"; });
      if (it_text == pe.sections().end())
        throw std::runtime_error("Section .text not found");

      std::span<std::uint8_t> text_sec(ntdll_module + it_text->VirtualAddress, it_text->SizeOfRawData);
      auto ldrp_find_tls_entry =
          Utility::signature_finder<"48 8B 05 ? ? ? ? 48 8D 15 ? ? ? ? 66 90">(text_sec);
      if (ldrp_find_tls_entry == 0)
        throw std::runtime_error("ldrp_find_tls_entry not found");

      auto ldrp_tls_list = (ldrp_find_tls_entry + 7) + (*reinterpret_cast<int*>(ldrp_find_tls_entry + 3));
      auto* fn = cc.add_func(Sig::get());
      auto result = cc.new_gpz();
      cc.mov(result, Imm(ldrp_tls_list));
      cc.mov(result, x86::qword_ptr(result));
      cc.ret(result);
      cc.end_func();
      return fn->label();
    }
  };

  class LdrpHandleTlsDataModule
  {
   public:
    using Sig = ModuleSignature<void, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "LdrpHandleTlsData";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("LdrpHandleTlsData").id();
    }

    MODULE_CALL_IMPL(LdrpHandleTlsDataModule);

    static auto emit(ShellcodeCompiler& cc) -> Label
    {
      auto* ntdll_module = reinterpret_cast<uint8_t*>(LI_MODULE("ntdll.dll").get());
      if (ntdll_module == nullptr)
        throw std::runtime_error("ntdll.dll not found");
      Pe::Pe64Module pe(ntdll_module);

      auto it_text = std::ranges::find_if(pe.sections(), [](const Pe::ImageSectionHeader& sec)
                                          { return std::string_view(sec.Name) == ".text"; });
      if (it_text == pe.sections().end())
        throw std::runtime_error("Section .text not found");

      std::span<std::uint8_t> text_sec(ntdll_module + it_text->VirtualAddress, it_text->SizeOfRawData);

      // auto address_found = Utility::signature_finder<"39 05 ? ? ? ? 0F 84 ? ? ? ? 83 B9 ? ? ? ? ? 0F 84 ? ?
      // ? ?">(text_sec);
      auto ldrp_caller = Utility::signature_finder<"E8 ? ? ? ? 8B D8 85 C0 79 CF">(text_sec);
      if (ldrp_caller == 0)
        throw std::runtime_error("ldrp_caller not found");

      auto ldrp_handle_tls_data = (ldrp_caller + 5) + *reinterpret_cast<int*>(ldrp_caller + 1);

      auto* fn = cc.add_func(FuncSignature::build<void, void*>());
      auto pLdr = cc.new_gpz("pLdr");
      fn->set_arg(0, pLdr);

      detail::invoke<void>(cc, ldrp_handle_tls_data, pLdr);
      cc.ret();

      cc.end_func();
      return fn->label();
    }

   private:
    std::string_view name_;
  };
}  // namespace insomnia::injector::shellcode