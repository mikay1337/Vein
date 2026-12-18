#pragma once

#include "InsomniaCore/pe/pe.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/injection/injection_type.hpp"
#include "injector/shellcode/module/memcpy_module.hpp"
#include "injector/shellcode/module/nt_alloc_module.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;

  class MapSectionModule
  {
   public:
    using Sig = ModuleSignature<int, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "ManualMap::MapSection";
    };
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("ManualMap::MapSection").id();
    }
    using requirements = detail::depends_on<NtAllocModule, MemcpyModule>;

    MODULE_CALL_IMPL(MapSectionModule);

    static auto emit(ShellcodeCompiler& cc, InjectionContext& ctx) -> Label
    {
      auto end_fail = cc.new_label();
      // const auto options = ctx->injector_ctx->options;
      Pe::Pe64File pe(ctx.dll_file_.get_memory_data());

      auto* fn = cc.add_func(Sig::get());
      std::size_t imageSize = pe.headers().opt()->SizeOfImage + 0x1000;

      // 1. Ambil label global untuk menyimpan ImageBase agar modul lain bisa akses
      auto pImageBaseLabel = cc.embed_data<"pImageBase">(nullptr, 8);

      // 2. Alokasi Memori Target
      auto alloc_result =
          NtAllocModule::call(cc, Imm(0), Imm(imageSize), Imm(MEM_COMMIT | MEM_RESERVE), Imm(PAGE_READWRITE));
      cc.test(alloc_result, alloc_result);
      cc.jz(end_fail);  // Jika 0 (NULL), maka fail

      // Simpan hasil alokasi ke label global
      auto pGlobalBase = cc.new_gpz();
      cc.lea(pGlobalBase, x86::ptr(pImageBaseLabel));
      cc.mov(x86::qword_ptr(pGlobalBase), alloc_result);

      // 3. Salin Header
      // Asumsi: Kita mengirimkan alamat DLL mentah melalui argument atau global label
      // Untuk contoh ini, kita embed header (kecil, tidak apa-apa)
      auto dll_raw = ctx.dll_file_.get_memory_data();
      auto header_data = cc.embed_data(dll_raw.data(), pe.headers().opt()->SizeOfHeaders);
      auto pHeaderSrc = cc.new_gpz();
      cc.lea(pHeaderSrc, x86::ptr(header_data));
      MemcpyModule::call(cc, alloc_result, pHeaderSrc, Imm(pe.headers().opt()->SizeOfHeaders));

      // 4. Salin Sections
      for (const auto& sec : pe.sections())
      {
        if (sec.SizeOfRawData == 0)
          continue;

        // DEST: Base + VirtualAddress (RVA)
        auto dst_addr = cc.new_gpz();
        cc.lea(dst_addr, x86::ptr(alloc_result, static_cast<int>(sec.VirtualAddress)));

        // SRC: Kita embed data section ke shellcode (Hati-hati: Ukuran file membengkak)
        auto sec_label = cc.embed_data(pe.byOffset<uint8_t>(sec.PointerToRawData), sec.SizeOfRawData);

        auto src_addr = cc.new_gpz();
        cc.lea(src_addr, x86::ptr(sec_label));
        MemcpyModule::call(cc, dst_addr, src_addr, Imm(sec.SizeOfRawData));
      }

      cc.xor_(x86::eax, x86::eax);  // Return 0 (Success)
      cc.ret();

      cc.bind(end_fail);
      cc.mov(x86::eax, -1);
      cc.ret();

      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector::shellcode