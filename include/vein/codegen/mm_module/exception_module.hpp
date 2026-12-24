#pragma once

// ManualMap stage: exception directory (x64 only).
//
// Calls RtlAddFunctionTable(base+except_rva, size/12, base) resolved in-target
// from ntdll. x86: conservative no-op (no RUNTIME_FUNCTION table under SEH;
// the stage is recorded in the execution context for symmetry).

#include <cstdint>

#include "vein/codegen/api_modules.hpp"
#include "vein/codegen/compiler.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/codegen/mm_module/mm_frame.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

template <class Traits>
struct MmExceptionModule
{
  using requirements = depends_on<FindModuleByNameModule<Traits>, GetProcAddressModule<Traits>>;
  static constexpr auto symbol = Symbol("ManualMap::Exception");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    namespace x86 = asmjit::x86;
    using Req = mm::ReqOff<Traits>;
    auto& a = cc.assembler();
    auto frame = mm::make_emit(cc);
    auto label = a.new_label();
    frame.bind(label);
    constexpr std::int32_t kReq = mm::MmEmit<Traits>::kReqSlot;

    if constexpr (Traits::is_x64)
    {
      const auto ntdll_wide = to_wide("ntdll.dll");
      auto l_ntdll_wide = cc.embed_data(ntdll_wide.data(), ntdll_wide.size() * sizeof(wchar_t));
      auto l_rtl_name = cc.embed_data(mm::cstr_bytes("RtlAddFunctionTable").data(),
                                      mm::cstr_bytes("RtlAddFunctionTable").size());

      frame.set_stage(k_stage_exception);
      auto exc_done = a.new_label();
      auto exc_fail = a.new_label();
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.cmp(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(Req::exception_rva)), asmjit::Imm(0));
      a.je(exc_done);
      a.cmp(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(Req::exception_size)), asmjit::Imm(0));
      a.je(exc_done);
      frame.resolve_export(l_ntdll_wide, l_rtl_name);
      a.mov(x86::qword_ptr(x86::rbp, -0x78), x86::rax);  // rtl fn (api_tmp)
      a.test(x86::rax, x86::rax);
      a.je(exc_fail);
      // rcx = base+except_rva, rdx = size/12, r8 = base
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::r8, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
      a.mov(x86::rcx, x86::r8);
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(Req::exception_rva)));
      a.lea(x86::rcx, x86::ptr(x86::rcx, x86::rax));
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(Req::exception_size)));
      a.cdq();
      a.mov(x86::r9d, asmjit::Imm(12));  // r9d, not ecx: rcx holds the table ptr
      a.idiv(x86::r9d);
      a.mov(x86::rdx, x86::rax);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::r8, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
      // Publish the table identity before the call: the unload stage can only
      // delete a table it can name, and `exception_added` is set afterwards.
      auto skip_table = a.new_label();
      a.mov(x86::r10, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::import_rollback_slot)));
      a.test(x86::r10, x86::r10);
      a.je(skip_table);
      a.mov(x86::ptr(x86::r10, 0x10), x86::rcx);
      a.mov(x86::ptr(x86::r10, 0x18), x86::rdx);
      a.bind(skip_table);
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x78));
      frame.call_plain(x86::r11);
      a.test(x86::al, x86::al);
      a.je(exc_fail);
      // Record that the table is live so unload knows to delete it.
      auto flag_done = a.new_label();
      a.mov(x86::r10, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::r10, x86::ptr(x86::r10, static_cast<std::int32_t>(Req::import_rollback_slot)));
      a.test(x86::r10, x86::r10);
      a.je(flag_done);
      a.mov(x86::dword_ptr(x86::r10, 8), asmjit::Imm(1));
      a.bind(flag_done);
      a.jmp(exc_done);
      a.bind(exc_fail);
      frame.fail_with(0xC0000001);  // STATUS_UNSUCCESSFUL
      a.bind(exc_done);
    }
    else
    {
      // No RUNTIME_FUNCTION table and no AddFunctionTable on x86 SEH in this
      // design revision; stage recorded for symmetry, nothing to call.
      frame.set_stage(k_stage_exception);
    }

    frame.return_image_base();
    frame.end();
    return label;
  }
};

}  // namespace vein::codegen
