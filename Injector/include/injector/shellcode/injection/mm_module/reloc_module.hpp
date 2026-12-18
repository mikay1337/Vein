#pragma once

#include "InsomniaCore/pe/pe.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/injection/injection_type.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class RelocModule
  {
   public:
    using Sig = ModuleSignature<int, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "ManualMap::Reloc";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("ManualMap::Reloc").id();
    }
    MODULE_CALL_IMPL(RelocModule);
    static auto emit(ShellcodeCompiler& cc, InjectionContext& ctx) -> Label
    {
      auto* fn = cc.add_func(FuncSignature::build<int, void*>());
      Pe::Pe64File pe(ctx.dll_file_.get_memory_data());

      auto end_label = cc.new_label();
      auto pImageBaseLabel = cc.get_shared_label<"pImageBase">();
      auto pImageBase = cc.new_gpz("pImageBase");
      cc.mov(pImageBase, x86::ptr(pImageBaseLabel));

      auto header_image_base = cc.new_gpz();
      auto location_delta = cc.new_gpz("image_delta");
      cc.mov(header_image_base, Imm(pe.headers().opt()->ImageBase));
      cc.mov(location_delta, pImageBase);
      cc.sub(location_delta, header_image_base);

      cc.test(location_delta, location_delta);
      cc.jz(end_label);

      for (const auto& reloc : pe.relocs())
      {
        const auto va = static_cast<int32_t>(reloc.descriptor()->VirtualAddress);

        for (const auto& reloc_entry : reloc)
        {
          if (!reloc_entry.valid())
            continue;

          // Kita hanya menangani IMAGE_REL_BASED_DIR64 untuk x64
          if (reloc_entry.reloc()->type() != Pe::RelocType::Dir64)
            continue;

          auto target_address = cc.new_gpz();

          cc.lea(target_address, ptr(pImageBase, va + reloc_entry.reloc()->offsetInPage));

          cc.add(x86::ptr(target_address), location_delta);
        }
      }

      cc.bind(end_label);
      cc.xor_(x86::eax, x86::eax);
      cc.ret();
      cc.end_func();
      return fn->label();
    }

   private:
    std::span<std::uint8_t> dll_raw_;
    std::string_view name_;
  };
}  // namespace insomnia::injector::shellcode