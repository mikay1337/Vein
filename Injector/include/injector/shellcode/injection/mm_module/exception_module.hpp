#pragma once

#include <cstdint>
#include "InsomniaCore/external/phnt/phnt.h"
#include "InsomniaCore/pe/pe.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/injection/injection_type.hpp"
#include "injector/shellcode/module/memcpy_module.hpp"
#include "injector/shellcode/module/nt_protect_module.hpp"

namespace insomnia::injector::shellcode
{
  using namespace asmjit;
  class ExceptionModule
  {
   public:
    using Sig = ModuleSignature<int, void*>;
    static auto name() noexcept -> std::string_view
    {
      return "ManualMap::Exception";
    }
    static constexpr auto id() noexcept -> SymbolType
    {
      return SymbolID("ManualMap::Exception").id();
    }
    using requirements = detail::depends_on<NtProtectModule, MemcpyModule>;
    MODULE_CALL_IMPL(ExceptionModule);
    static auto init_veh_handler(ShellcodeCompiler& cc) -> void
    {
      asmjit::BaseNode* prev_cursor = cc.cursor();
      cc.set_cursor(nullptr);
      cc.section(cc.get_shellcode_context()->data_section_);

      auto L_VEH = cc.create_shared_label<"VectoredHandler">();
      auto L_VEH_End = cc.create_shared_label<"VectoredHandlerEnd">();
      auto L_Data_Base = cc.create_shared_label<"VectoredHandler::pImageBase">();
      auto L_Data_Size = cc.create_shared_label<"VectoredHandler::pImageSize">();

      cc.bind(L_VEH);
      auto* fn = cc.add_func(FuncSignature::build<LONG, EXCEPTION_POINTERS*>());

      auto pEP = cc.new_gpz("pEP");
      auto pExceptionRecord = cc.new_gpz("pExceptionRecord");
      auto pImageBase = cc.new_gpz("pImageBase");
      auto pImageSize = cc.new_gpz("pImageSize");
      auto L_exit = cc.new_label();

      fn->set_arg(0, pEP);
      cc.mov(pExceptionRecord, x86::qword_ptr(pEP, offsetof(EXCEPTION_POINTERS, ExceptionRecord)));

      // --- PERBAIKAN RIP-RELATIVE ---
      // Kita ambil alamat instruksi saat ini untuk menghitung lokasi data secara relatif
      cc.mov(pImageBase, x86::qword_ptr(L_Data_Base));
      cc.mov(pImageSize, x86::qword_ptr(L_Data_Size));

      // Logika pengecekan MSC Exception
      constexpr std::uint32_t EH_EXCEPTION_NUMBER = (0xE0000000 | 'msc'); // NOLINT
      constexpr std::uint32_t EH_PURE_MAGIC_NUMBER1 = 0x01994000;
      constexpr std::uint32_t EH_MAGIC_NUMBER1 = 0x19930520;

      cc.cmp(x86::dword_ptr(pExceptionRecord, offsetof(EXCEPTION_RECORD, ExceptionCode)),
             Imm(EH_EXCEPTION_NUMBER));
      cc.jne(L_exit);

      // ExceptionInformation[2] adalah pThrowImageBase
      auto pThrowBase = cc.new_gpz("pThrowBase");
      cc.mov(pThrowBase,
             x86::qword_ptr(pExceptionRecord, offsetof(EXCEPTION_RECORD, ExceptionInformation[2])));

      cc.cmp(pThrowBase, pImageBase);
      cc.jb(L_exit);

      auto pImageEnd = cc.new_gpz("pImageEnd");
      cc.lea(pImageEnd, x86::ptr(pImageBase, pImageSize));
      cc.cmp(pThrowBase, pImageEnd);
      cc.jnb(L_exit);

      // Verifikasi Magic Number dan Reserved field
      cc.cmp(x86::qword_ptr(pExceptionRecord, offsetof(EXCEPTION_RECORD, ExceptionInformation[0])),
             Imm(EH_PURE_MAGIC_NUMBER1));
      cc.jne(L_exit);
      cc.cmp(x86::qword_ptr(pExceptionRecord, offsetof(EXCEPTION_RECORD, ExceptionInformation[3])), Imm(0));
      cc.jnz(L_exit);

      auto new_magic_number = cc.new_gpz();
      cc.mov(new_magic_number, Imm(EH_MAGIC_NUMBER1));
      cc.mov(x86::qword_ptr(pExceptionRecord, offsetof(EXCEPTION_RECORD, ExceptionInformation[0])),
             new_magic_number);
      // Fixup: Set ImageBase target ke field ExceptionInformation[3]
      cc.mov(x86::qword_ptr(pExceptionRecord, offsetof(EXCEPTION_RECORD, ExceptionInformation[3])),
             pImageBase);

      cc.bind(L_exit);
      cc.mov(x86::eax, EXCEPTION_CONTINUE_SEARCH);
      cc.ret();
      cc.end_func();

      // --- DATA BLOCK ---
      cc.align(AlignMode::kData, 8);
      cc.bind(L_Data_Base);
      cc.embed_uint64(0);
      cc.bind(L_Data_Size);
      cc.embed_uint64(0);
      cc.bind(L_VEH_End);

      cc.section(cc.get_shellcode_context()->text_section_);
      cc.set_cursor(prev_cursor);
    }

    static auto emit(ShellcodeCompiler& cc, InjectionContext& ctx) -> Label
    {
      init_veh_handler(cc);

      auto* fn = cc.add_func(FuncSignature::build<int, void*>());
      Pe::Pe64File pe(ctx.dll_file_.get_memory_data());
      auto pImageBase = cc.new_gpz("pImageBase");
      cc.mov(pImageBase, x86::ptr(cc.get_shared_label<"pImageBase">()));

      {
        auto L_VEH = cc.get_shared_label<"VectoredHandler">();
        auto L_VEH_End = cc.get_shared_label<"VectoredHandlerEnd">();
        auto pVectoredHandlerAddr = cc.new_gpz();
        auto pVectoredShell = cc.new_gpz();
        auto vectorSize = cc.new_gpz();
        cc.lea(pVectoredHandlerAddr, x86::ptr(pImageBase, static_cast<int>(pe.headers().opt()->SizeOfImage)));
        cc.lea(pVectoredShell, x86::ptr(L_VEH));
        cc.lea(vectorSize, x86::ptr(L_VEH_End));
        cc.sub(vectorSize, pVectoredShell);

        auto L_Data_Base = cc.get_shared_label<"VectoredHandler::pImageBase">();
        auto L_Data_Size = cc.get_shared_label<"VectoredHandler::pImageSize">();
        cc.mov(x86::qword_ptr(L_Data_Base), pImageBase);
        cc.mov(x86::qword_ptr(L_Data_Size), pe.headers().opt()->SizeOfImage);

        MemcpyModule::call(cc, pVectoredHandlerAddr, pVectoredShell, vectorSize);
        NtProtectModule::call(cc, pVectoredHandlerAddr, vectorSize, PAGE_EXECUTE_READ, 0i64);

        auto rtlAddVectoredExceptionHandle =
            LI_FN(RtlAddVectoredExceptionHandler).in_safe_cached(LI_MODULE("ntdll.dll").get());
        if (rtlAddVectoredExceptionHandle == nullptr)
          throw std::runtime_error("RtlAddVectoredExceptionHandler not found");

        detail::invoke<void>(cc, rtlAddVectoredExceptionHandle, 1, pVectoredHandlerAddr);
      }

      auto pRtlAddFunctionTable = LI_FN(RtlAddFunctionTable).in_safe_cached(LI_MODULE("ntdll.dll").get());
      if (pRtlAddFunctionTable == nullptr)
        throw std::runtime_error("RtlAddFunctionTable not found");

      const auto except_dir = pe.headers().opt()->DataDirectory[Pe::K_IMAGE_DIRECTORY_ENTRY_EXCEPTION];
      if (except_dir.Size != 0)
      {
        auto pExceptionHadlers = cc.new_gpz();
        cc.lea(pExceptionHadlers, x86::ptr(pImageBase, static_cast<int>(except_dir.VirtualAddress)));
        std::size_t entry_count = except_dir.Size / sizeof(RUNTIME_FUNCTION);
        detail::invoke<void>(cc, pRtlAddFunctionTable, pExceptionHadlers, entry_count, pImageBase);
      }

      cc.xor_(x86::eax, x86::eax);
      cc.ret();
      cc.end_func();
      return fn->label();
    }
  };
}  // namespace insomnia::injector::shellcode
