#pragma once

// ManualMap stage: LdrLockLoaderLock / LdrUnlockLoaderLock (M9).
//
// Gated by ManualMapOptions::RunUnderLdrLock (option_bits bit 20). The lock
// state lives in the request block so the lock can be taken by this module
// and released by any later stage's epilogue (ReleaseLoaderLock is part of
// every ManualMap entry).

#include <cstdint>
#include <string_view>

#include "vein/codegen/api_modules.hpp"
#include "vein/codegen/compiler.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/codegen/mm_module/mm_frame.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

template <class Traits>
struct MmLoaderLockModule
{
  using requirements = depends_on<FindModuleByNameModule<Traits>, GetProcAddressModule<Traits>>;
  static constexpr auto symbol = Symbol("ManualMap::LoaderLock");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    namespace x86 = asmjit::x86;
    using Req = mm::ReqOff<Traits>;
    auto& a = cc.assembler();
    auto frame = mm::make_emit(cc);
    auto label = a.new_label();
    frame.bind(label);

    const auto ntdll_wide = to_wide("ntdll.dll");
    auto l_ntdll_wide = cc.embed_data(ntdll_wide.data(), ntdll_wide.size() * sizeof(wchar_t));
    auto l_ldrlock_name = cc.embed_data(mm::cstr_bytes("LdrLockLoaderLock").data(),
                                        mm::cstr_bytes("LdrLockLoaderLock").size());
    auto l_ldrunlock_name = cc.embed_data(mm::cstr_bytes("LdrUnlockLoaderLock").data(),
                                          mm::cstr_bytes("LdrUnlockLoaderLock").size());

    if constexpr (Traits::is_x64)
    {
      auto lock_done = a.new_label();
      auto lock_fail = a.new_label();
      a.mov(x86::qword_ptr(x86::rbp, mm::MmEmit<Traits>::kReqSlot), x86::rcx);
      frame.set_stage(k_stage_loader_lock);
      // M10: RunUnderLdrLock gates the lock; held stays 0 when clear.
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, mm::MmEmit<Traits>::kReqSlot));
      a.test(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(Req::option_bits)),
             asmjit::Imm(static_cast<std::int32_t>(mm::kOptRunUnderLdrLock)));
      a.je(lock_done);
      frame.resolve_export(l_ntdll_wide, l_ldrlock_name);
      a.test(x86::rax, x86::rax);
      a.je(lock_fail);
      a.mov(x86::qword_ptr(x86::rbp, -0x1D8), x86::rax);  // lock_fn (frame local)
      frame.resolve_export(l_ntdll_wide, l_ldrunlock_name);
      a.test(x86::rax, x86::rax);
      a.je(lock_fail);
      a.mov(x86::qword_ptr(x86::rbp, -0x1D0), x86::rax);  // unlock_fn (frame local)
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, mm::MmEmit<Traits>::kReqSlot));
      a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x1D0));
      a.mov(x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_unlock_fn)), x86::rdx);
      a.mov(x86::dword_ptr(x86::rbp, -0x1E0), asmjit::Imm(0));  // disposition
      a.xor_(x86::ecx, x86::ecx);                               // Flags = 0
      a.lea(x86::rdx, x86::ptr(x86::rbp, -0x1E0));              // Disposition*
      a.lea(x86::r8, x86::ptr(x86::rbp, -0x1C0));               // Cookie*
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x1D8));
      frame.call_plain(x86::r11);
      a.test(x86::eax, x86::eax);
      a.js(lock_fail);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, mm::MmEmit<Traits>::kReqSlot));
      a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x1C0));
      a.mov(x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_lock_cookie)), x86::rdx);
      a.mov(x86::qword_ptr(x86::rax, static_cast<std::int32_t>(Req::loader_lock_held)), asmjit::Imm(1));
      a.jmp(lock_done);
      a.bind(lock_fail);
      frame.fail_with(static_cast<std::int32_t>(0xC0000001u));  // STATUS_UNSUCCESSFUL
      a.bind(lock_done);
    }
    else
    {
      auto lock_done = a.new_label();
      auto lock_fail = a.new_label();
      frame.set_stage(k_stage_loader_lock);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, mm::MmEmit<Traits>::kReqSlot));
      a.test(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::option_bits)),
             asmjit::Imm(static_cast<std::int32_t>(mm::kOptRunUnderLdrLock)));
      a.je(lock_done);
      frame.resolve_export(l_ntdll_wide, l_ldrlock_name);
      a.test(x86::eax, x86::eax);
      a.je(lock_fail);
      a.mov(x86::dword_ptr(x86::ebp, -0x10C), x86::eax);  // lock_fn
      frame.resolve_export(l_ntdll_wide, l_ldrunlock_name);
      a.test(x86::eax, x86::eax);
      a.je(lock_fail);
      a.mov(x86::dword_ptr(x86::ebp, -0x108), x86::eax);  // unlock_fn
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, mm::MmEmit<Traits>::kReqSlot));
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x108));
      a.mov(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_unlock_fn)), x86::edx);
      a.mov(x86::dword_ptr(x86::ebp, -0x110), asmjit::Imm(0));     // disposition
      a.lea(x86::eax, x86::ptr(x86::ebp, -0x110));                 // arg2 Disposition*
      a.lea(x86::ecx, x86::ptr(x86::ebp, -0x100));                 // arg3 Cookie*
      a.mov(x86::edx, asmjit::Imm(0));                             // arg1 Flags
      a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x10C));
      frame.call3(x86::esi, x86::edx, x86::eax, x86::ecx);
      a.test(x86::eax, x86::eax);
      a.js(lock_fail);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, mm::MmEmit<Traits>::kReqSlot));
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x100));
      a.mov(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_lock_cookie)), x86::edx);
      a.mov(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_lock_held)), asmjit::Imm(1));
      a.jmp(lock_done);
      a.bind(lock_fail);
      frame.fail_with(static_cast<std::int32_t>(0xC0000001u));
      a.bind(lock_done);
    }

    frame.return_image_base();
    frame.end();
    return label;
  }
};

}  // namespace vein::codegen
