#pragma once

#include <cstddef>

#include "InsomniaCore/pe/pe.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/injection/injection_type.hpp"
#include "injector/shellcode/module/ldrp_handle_tls_data_module.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;

  class HandleTlsModule
  {
   public:
    using Sig = ModuleSignature<int, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "ManualMap::HandleTls";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("ManualMap::HandleTls").id();
    }
    MODULE_CALL_IMPL(HandleTlsModule);
    using requirements = detail::depends_on<LdrpHandleTlsDataModule, LdrpTlsListModule>;
    static auto emit(ShellcodeCompiler& cc, InjectionContext& ctx) -> Label
    {
      auto* fn = cc.add_func(FuncSignature::build<int, void*>());
      Pe::Pe64File pe(ctx.dll_file_.get_memory_data());

      if (pe.valid())
      {
        const auto* tls = pe.directory(Pe::K_IMAGE_DIRECTORY_ENTRY_TLS);

        if (tls != nullptr && tls->VirtualAddress != 0)
        {
          auto pImageBase = cc.new_gpz("pImageBase");
          auto dummyLdrData = cc.new_gpz();
          cc.mov(pImageBase, x86::qword_ptr(cc.get_shared_label<"pImageBase">()));
          auto stack = cc.new_stack(0x500, 8);
          cc.lea(dummyLdrData, stack);

          cc.mov(x86::qword_ptr(dummyLdrData, offsetof(LDR_DATA_TABLE_ENTRY, DllBase)), pImageBase);
          LdrpHandleTlsDataModule::call(cc, dummyLdrData);

          auto pTls = cc.new_gpz("pTls");
          cc.lea(pTls, ptr(pImageBase, static_cast<int>(tls->VirtualAddress)));

          auto pCallbackArray = cc.new_gpz("pCallbackArray");
          // Ambil alamat awal array callback
          cc.mov(pCallbackArray, qword_ptr(pTls, offsetof(Pe::ImageTlsDirectory64, AddressOfCallBacks)));

          auto L_back = cc.new_label();
          auto L_end = cc.new_label();

          cc.bind(L_back);

          auto currentFn = cc.new_gpz("currentFn");
          cc.mov(currentFn, qword_ptr(pCallbackArray));  // Baca VA dari array (64-bit)

          // Jika callback == NULL, array berakhir
          cc.test(currentFn, currentFn);
          cc.jz(L_end);

          // Invoke Callback: void(void* dllBase, uint32_t reason, void* reserved)
          detail::invoke<int>(cc, currentFn, pImageBase, DLL_PROCESS_ATTACH, 0);

          // Increment ke entry berikutnya (8 byte untuk VA 64-bit)
          cc.add(pCallbackArray, 8);
          cc.jmp(L_back);

          cc.bind(L_end);

          {
            auto LdrTlsList = LdrpTlsListModule::call(cc);
            cc.new_gpz();  // LIST_ENTRY*

            struct TLS_ENTRY
            {
              LIST_ENTRY TlsEntryLinks;
              IMAGE_TLS_DIRECTORY TlsDirectory;
              PVOID ModuleEntry;  // LdrDataTableEntry
              SIZE_T TlsIndex;
            };

            auto list_current = cc.new_gpz();
            auto entry = cc.new_gpz();

            auto L_back = cc.new_label();
            auto L_exit = cc.new_label();
            auto L_next_entry = cc.new_label();
            cc.mov(list_current, x86::qword_ptr(LdrTlsList, offsetof(LIST_ENTRY, Flink)));
            cc.bind(L_back);
            cc.cmp(list_current, LdrTlsList);
            cc.je(L_exit);

            // Entry = CONTAINING_RECORD(list_current, TLS_ENTRY, TlsEntryLinks)
            // Karena TlsEntryLinks di offset 0, entry == list_current
            cc.mov(entry, x86::qword_ptr(list_current, offsetof(TLS_ENTRY, ModuleEntry)));
            cc.cmp(entry, dummyLdrData);  // Bandingkan langsung dengan register alokasi tadi
            cc.jne(L_next_entry);

            // Ketemu: set ModuleEntry = NULL
            // cc.db(0xCC);
            auto null_val = cc.new_gpz();
            cc.xor_(null_val, null_val);
            cc.mov(x86::qword_ptr(list_current, offsetof(TLS_ENTRY, ModuleEntry)),
                   null_val);  // 1. Ambil Flink dan Blink dari entry yang ditemukan

            auto Flink = cc.new_gpz("Flink");
            auto Blink = cc.new_gpz("Blink");

            // list_current adalah pointer ke LIST_ENTRY TlsEntryLinks
            cc.mov(Flink, x86::qword_ptr(list_current, offsetof(LIST_ENTRY, Flink)));
            cc.mov(Blink, x86::qword_ptr(list_current, offsetof(LIST_ENTRY, Blink)));

            // 2. Lakukan Unlink (RemoveEntryList)
            // Flink->Blink = Blink;
            cc.mov(x86::qword_ptr(Flink, offsetof(LIST_ENTRY, Blink)), Blink);
            // Blink->Flink = Flink;
            cc.mov(x86::qword_ptr(Blink, offsetof(LIST_ENTRY, Flink)), Flink);

            //// 3. Opsional: Set Flink/Blink di entry kita ke NULL/Self agar aman
            // cc.mov(x86::qword_ptr(list_current, offsetof(LIST_ENTRY, Flink)), null_val);
            // cc.mov(x86::qword_ptr(list_current, offsetof(LIST_ENTRY, Blink)), null_val);

            cc.jmp(L_exit);

            cc.bind(L_next_entry);
            cc.mov(list_current, x86::qword_ptr(list_current, offsetof(LIST_ENTRY, Flink)));
            cc.jmp(L_back);
            cc.bind(L_exit);
          }
        }
      }

      cc.xor_(x86::eax, x86::eax);
      cc.ret();
      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector::shellcode
