#pragma once

// ManualMap stage: release the loader-owned TLS node (M9 C3, P0-1 step 2).
//
// The TLS stage calls LdrpHandleTlsData, which allocates an LDRP_TLS_ENTRY
// from ntdll's heap and links it into LdrpTlsList. The node is owned by the
// loader, so only the loader's own helper may remove it:
//
//   LdrpReleaseTlsEntry(entry):
//     lock LdrpTlsLock, walk LdrpTlsList for the node whose
//     ModuleEntry == entry, unlink it, clear the entry's TLS bitmap bit,
//     unlock, RtlFreeHeap the node.
//
// This stage is the target-side half of the rollback. It only runs when the
// host published a verified &LdrpReleaseTlsEntry (PDB-resolved RVA inside
// ntdll with the prologue bytes read back from the target - see
// loadedr::loader_tls_gate_ready). It re-validates that gate in-target
// (address range + prologue) before calling, exactly like the TLS stage does
// for the handler, so a stale RVA from a mismatched build is never executed.
//
// The loader lock is taken around the call: another target thread must never
// walk LdrpTlsList while the node is unlinked. The helper takes LdrpTlsLock
// itself, so the loader lock is defence in depth, not a correctness crutch.
//
// Contract: same entry convention as every stage (x64 rcx / x86 [ebp+8] =
// request pointer) but the result is 1 on success, 0 on failure, and the
// NTSTATUS is published to the host-owned `loader_release_slot`. Both are
// plain functions: this stage never touches the execution context, because a
// rollback is a host-side recovery step, not a map stage.

#include <cstdint>

#include "vein/codegen/api_modules.hpp"
#include "vein/codegen/compiler.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/codegen/mm_module/mm_frame.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

// NTSTATUS values reported by the rollback stage (u32 form).
inline constexpr std::int32_t kStatusSuccess = 0x00000000;
inline constexpr std::int32_t kStatusNotImplemented = static_cast<std::int32_t>(0xC0000002u);

template <class Traits>
struct MmReleaseTlsModule
{
  using requirements = depends_on<FindModuleByNameModule<Traits>, GetProcAddressModule<Traits>>;
  static constexpr auto symbol = Symbol("ManualMap::ReleaseTls");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    namespace x86 = asmjit::x86;
    using Req = mm::ReqOff<Traits>;
    auto& a = cc.assembler();
    auto frame = mm::make_emit(cc);
    auto label = a.new_label();
    frame.bind(label);
    constexpr std::int32_t kReq = mm::MmEmit<Traits>::kReqSlot;

    const auto ntdll_wide = to_wide("ntdll.dll");
    auto l_ntdll_wide = cc.embed_data(ntdll_wide.data(), ntdll_wide.size() * sizeof(wchar_t));
    auto l_lock_name =
        cc.embed_data(mm::cstr_bytes("LdrLockLoaderLock").data(), mm::cstr_bytes("LdrLockLoaderLock").size());
    auto l_unlock_name =
        cc.embed_data(mm::cstr_bytes("LdrUnlockLoaderLock").data(), mm::cstr_bytes("LdrUnlockLoaderLock").size());

    if constexpr (Traits::is_x64)
    {
      // Frame locals: status -0x1B8, lock held -0x1C8, cookie -0x1C0,
      // lock fn -0x1D0, unlock fn -0x1D8, disposition -0x1E0.
      auto gate_ok = a.new_label();
      auto gate_fail = a.new_label();
      auto call_release = a.new_label();
      auto skip_lock = a.new_label();
      auto publish = a.new_label();
      auto publish_done = a.new_label();

      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::r13, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_entry)));
      a.mov(x86::r14, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_release_gate)));
      a.mov(x86::r15, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_ntdll_base)));
      a.mov(x86::rbx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_ntdll_size)));
      a.test(x86::r13, x86::r13);
      a.je(gate_fail);
      a.test(x86::r14, x86::r14);
      a.je(gate_fail);
      a.test(x86::r15, x86::r15);
      a.je(gate_fail);
      // In-target gate: releaser inside ntdll and stable prologue matches.
      a.cmp(x86::r14, x86::r15);
      a.jb(gate_fail);
      a.add(x86::rbx, x86::r15);
      a.cmp(x86::r14, x86::rbx);
      a.jae(gate_fail);
      a.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_release_prologue)));
      a.mov(x86::rcx, x86::ptr(x86::r14));
      a.cmp(x86::rcx, x86::rdx);
      a.jne(gate_fail);
      a.jmp(gate_ok);

      a.bind(gate_ok);
      // Take the loader lock (best effort: the helper locks LdrpTlsLock too).
      a.mov(x86::qword_ptr(x86::rbp, -0x1C8), asmjit::Imm(0));
      frame.resolve_export(l_ntdll_wide, l_lock_name);
      a.test(x86::rax, x86::rax);
      a.je(skip_lock);
      a.mov(x86::qword_ptr(x86::rbp, -0x1D0), x86::rax);
      frame.resolve_export(l_ntdll_wide, l_unlock_name);
      a.test(x86::rax, x86::rax);
      a.je(skip_lock);
      a.mov(x86::qword_ptr(x86::rbp, -0x1D8), x86::rax);
      a.mov(x86::dword_ptr(x86::rbp, -0x1E0), asmjit::Imm(0));
      a.xor_(x86::ecx, x86::ecx);
      a.lea(x86::rdx, x86::ptr(x86::rbp, -0x1E0));
      a.lea(x86::r8, x86::ptr(x86::rbp, -0x1C0));
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x1D0));
      frame.call_plain(x86::r11);
      a.test(x86::eax, x86::eax);
      a.js(skip_lock);
      a.mov(x86::qword_ptr(x86::rbp, -0x1C8), asmjit::Imm(1));
      a.bind(skip_lock);

      a.bind(call_release);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::rcx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_entry)));
      a.mov(x86::r11, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_release_gate)));
      frame.call_plain(x86::r11);  // LdrpReleaseTlsEntry(entry)
      a.mov(x86::qword_ptr(x86::rbp, -0x1B8), x86::rax);

      // Unlock only when the lock was taken.
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x1C8));
      a.test(x86::rax, x86::rax);
      a.je(publish);
      a.xor_(x86::ecx, x86::ecx);
      a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x1C0));
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x1D8));
      frame.call_plain(x86::r11);
      a.jmp(publish);

      a.bind(gate_fail);
      a.mov(x86::qword_ptr(x86::rbp, -0x1B8), asmjit::Imm(kStatusNotImplemented));

      a.bind(publish);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_release_slot)));
      a.test(x86::rdx, x86::rdx);
      a.je(publish_done);
      a.mov(x86::ecx, x86::dword_ptr(x86::rbp, -0x1B8));
      a.mov(x86::dword_ptr(x86::rdx), x86::ecx);
      a.bind(publish_done);
      a.mov(x86::eax, x86::dword_ptr(x86::rbp, -0x1B8));
      a.test(x86::eax, x86::eax);
      a.sete(x86::al);
      a.movzx(x86::eax, x86::al);
    }
    else
    {
      // Frame locals: status -0x114, lock held -0x118, cookie -0x100,
      // lock fn -0x10C, unlock fn -0x108, disposition -0x110.
      auto gate_ok = a.new_label();
      auto gate_fail = a.new_label();
      auto call_release = a.new_label();
      auto skip_lock = a.new_label();
      auto publish = a.new_label();
      auto publish_done = a.new_label();

      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::edi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_entry)));
      a.mov(x86::esi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_release_gate)));
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_ntdll_base)));
      a.mov(x86::ebx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_ntdll_size)));
      a.test(x86::edi, x86::edi);
      a.je(gate_fail);
      a.test(x86::esi, x86::esi);
      a.je(gate_fail);
      a.test(x86::ecx, x86::ecx);
      a.je(gate_fail);
      a.cmp(x86::esi, x86::ecx);
      a.jb(gate_fail);
      a.add(x86::ebx, x86::ecx);
      a.cmp(x86::esi, x86::ebx);
      a.jae(gate_fail);
      a.mov(x86::ebx, x86::dword_ptr(x86::esi));
      a.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_release_prologue)));
      a.cmp(x86::ebx, x86::edx);
      a.jne(gate_fail);
      a.jmp(gate_ok);

      a.bind(gate_ok);
      a.mov(x86::dword_ptr(x86::ebp, -0x118), asmjit::Imm(0));
      frame.resolve_export(l_ntdll_wide, l_lock_name);
      a.test(x86::eax, x86::eax);
      a.je(skip_lock);
      a.mov(x86::dword_ptr(x86::ebp, -0x10C), x86::eax);
      frame.resolve_export(l_ntdll_wide, l_unlock_name);
      a.test(x86::eax, x86::eax);
      a.je(skip_lock);
      a.mov(x86::dword_ptr(x86::ebp, -0x108), x86::eax);
      a.mov(x86::dword_ptr(x86::ebp, -0x110), asmjit::Imm(0));
      a.lea(x86::eax, x86::ptr(x86::ebp, -0x110));
      a.lea(x86::ecx, x86::ptr(x86::ebp, -0x100));
      a.mov(x86::edx, asmjit::Imm(0));
      a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x10C));
      frame.call3(x86::esi, x86::edx, x86::eax, x86::ecx);
      a.test(x86::eax, x86::eax);
      a.js(skip_lock);
      a.mov(x86::dword_ptr(x86::ebp, -0x118), asmjit::Imm(1));
      a.bind(skip_lock);

      a.bind(call_release);
      // x86 LdrpReleaseTlsEntry is __fastcall: entry in ecx, optional output
      // pointer in edx, plain `ret` (verified: `ret` at 0x2A132, no ret 4).
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_entry)));
      a.mov(x86::esi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_release_gate)));
      a.xor_(x86::edx, x86::edx);
      a.call(x86::esi);  // LdrpReleaseTlsEntry(entry, nullptr)
      a.mov(x86::dword_ptr(x86::ebp, -0x114), x86::eax);

      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x118));
      a.test(x86::eax, x86::eax);
      a.je(publish);
      a.mov(x86::ecx, asmjit::Imm(0));
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x100));
      a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x108));
      frame.call2(x86::esi, x86::ecx, x86::edx);
      a.jmp(publish);

      a.bind(gate_fail);
      a.mov(x86::dword_ptr(x86::ebp, -0x114), asmjit::Imm(kStatusNotImplemented));

      a.bind(publish);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_release_slot)));
      a.test(x86::edx, x86::edx);
      a.je(publish_done);
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x114));
      a.mov(x86::dword_ptr(x86::edx), x86::ecx);
      a.bind(publish_done);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x114));
      a.test(x86::eax, x86::eax);
      a.sete(x86::al);
      a.movzx(x86::eax, x86::al);
    }

    frame.end();
    return label;
  }
};

}  // namespace vein::codegen
