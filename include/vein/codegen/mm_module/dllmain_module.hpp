#pragma once

// ManualMap stage: DllMain (DLL_PROCESS_ATTACH) with lpReserved = userdata.
//
// The entry RVA is resolved against the image base in-target. The BOOL result
// is written through the host-owned result-slot pointer (req.dllmain_result)
// because the stub page may be freed before the host reads it; storing into
// the field itself would overwrite the pointer. A FALSE return fails the
// pipeline with STATUS_DLL_INIT_FAILED.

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
struct MmDllMainModule
{
  using requirements = depends_on<FindModuleByNameModule<Traits>, GetProcAddressModule<Traits>>;
  static constexpr auto symbol = Symbol("ManualMap::DllMain");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    namespace x86 = asmjit::x86;
    using Req = mm::ReqOff<Traits>;
    auto& a = cc.assembler();
    auto frame = mm::make_emit(cc);
    auto label = a.new_label();
    frame.bind(label);
    constexpr std::int32_t kReq = mm::MmEmit<Traits>::kReqSlot;

    frame.set_stage(k_stage_dllmain);
    auto dllmain_done = a.new_label();
    auto dllmain_fail = a.new_label();
    auto skip_result = a.new_label();

    if constexpr (Traits::is_x64)
    {
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(Req::entry)));
      a.test(x86::eax, x86::eax);
      a.je(dllmain_done);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::r11, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(Req::entry)));
      a.lea(x86::r11, x86::ptr(x86::r11, x86::rax));  // entry
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::rcx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
      a.mov(x86::edx, asmjit::Imm(1));  // DLL_PROCESS_ATTACH
      a.mov(x86::r8, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::reserved)));
      frame.call_plain(x86::r11);
      a.mov(x86::rdx, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::rdx, x86::ptr(x86::rdx, static_cast<std::int32_t>(Req::dllmain_result)));
      a.test(x86::rdx, x86::rdx);
      a.je(skip_result);
      a.mov(x86::qword_ptr(x86::rdx, 0), x86::rax);
      a.bind(skip_result);
      a.test(x86::eax, x86::eax);
      a.je(dllmain_fail);
    }
    else
    {
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::entry)));
      a.test(x86::eax, x86::eax);
      a.je(dllmain_done);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::esi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::image_base)));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::entry)));
      a.lea(x86::esi, x86::ptr(x86::esi, x86::eax));  // entry
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::image_base)));
      a.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::reserved)));
      a.mov(x86::edi, asmjit::Imm(1));  // DLL_PROCESS_ATTACH
      frame.call3(x86::esi, x86::ecx, x86::edi, x86::edx);
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::ecx, x86::dword_ptr(x86::ecx, static_cast<std::int32_t>(Req::dllmain_result)));
      a.test(x86::ecx, x86::ecx);
      a.je(skip_result);
      a.mov(x86::dword_ptr(x86::ecx, 0), x86::eax);
      a.bind(skip_result);
      a.test(x86::eax, x86::eax);
      a.je(dllmain_fail);
    }
    a.jmp(dllmain_done);
    a.bind(dllmain_fail);
    frame.fail_with(static_cast<std::int32_t>(0xC0000184u));  // STATUS_DLL_INIT_FAILED
    a.bind(dllmain_done);

    frame.return_image_base();
    frame.end();
    return label;
  }
};

}  // namespace vein::codegen
