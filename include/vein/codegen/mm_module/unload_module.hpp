#pragma once

// ManualMap stage: undo the loader state an Imports/Exception run created
// (M9 C4, P1-2).
//
// A failed injection (DllMain FALSE, a later stage failing, ...) used to leave
// two permanent process changes behind:
//
//   * every dependency the Imports stage had to load through LoadLibraryW
//     stayed loaded (reference count held by nobody), and
//   * the x64 RUNTIME_FUNCTION table registered by RtlAddFunctionTable stayed
//     registered, pointing into an image the host wanted to free.
//
// The Imports stage records the HMODULEs it loaded and the Exception stage
// records the table it registered in the host-owned ManualMapUnloadState
// block (manual_map_types.hpp). This stage consumes that block:
//
//   1. RtlDeleteFunctionTable(table) when a table was registered;
//   2. FreeLibrary(module) for each recorded module, last-in first-out.
//
// It never frees a module the target already had: only LoadLibraryW returns
// are recorded. Both lists are consumed in place, but the count is decremented
// only after the target call succeeds, so a failed FreeLibrary leaves the entry
// in place for a retry without double-freeing.
//
// Contract: same entry convention as every stage (x64 rcx / x86 [ebp+8] =
// request pointer). Returns 1 when everything was undone, 0 otherwise; the
// NTSTATUS is published to ManualMapUnloadState::status.

#include <cstdint>

#include "vein/codegen/api_modules.hpp"
#include "vein/codegen/compiler.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/codegen/mm_module/mm_frame.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

// NTSTATUS value the unload stage publishes on failure.
inline constexpr std::int32_t kUnloadStatusUnsuccessful = static_cast<std::int32_t>(0xC0000001u);

// Field offsets of ManualMapUnloadState live with the layout itself
// (manual_map_types.hpp: kUnloadStatusOff / kUnloadExceptionTableOff /
// kUnloadImportsOff).

template <class Traits>
struct MmUnloadModule
{
  using requirements = depends_on<FindModuleByNameModule<Traits>, GetProcAddressModule<Traits>>;
  static constexpr auto symbol = Symbol("ManualMap::Unload");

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
    const auto kernel_wide = to_wide("kernel32.dll");
    auto l_kernel_wide = cc.embed_data(kernel_wide.data(), kernel_wide.size() * sizeof(wchar_t));
    auto l_del_name =
        cc.embed_data(mm::cstr_bytes("RtlDeleteFunctionTable").data(), mm::cstr_bytes("RtlDeleteFunctionTable").size());
    auto l_free_name = cc.embed_data(mm::cstr_bytes("FreeLibrary").data(), mm::cstr_bytes("FreeLibrary").size());

    auto no_block = a.new_label();
    auto imports = a.new_label();
    auto loop = a.new_label();
    auto done = a.new_label();
    auto failed = a.new_label();
    auto publish = a.new_label();
    auto after = a.new_label();

    if constexpr (Traits::is_x64)
    {
      // r13 = unload block; locals: -0x1B8 = FreeLibrary, -0x1C0 = delete fn.
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::r13, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::import_rollback_slot)));
      a.test(x86::r13, x86::r13);
      a.je(no_block);
      a.mov(x86::dword_ptr(x86::r13, static_cast<std::int32_t>(kUnloadStatusOff)), asmjit::Imm(0));

      // 1. Exception table must go before the image can be freed.
      a.cmp(x86::dword_ptr(x86::r13, 8), asmjit::Imm(0));
      a.je(imports);
      frame.resolve_export(l_ntdll_wide, l_del_name);
      a.test(x86::rax, x86::rax);
      a.je(failed);
      a.mov(x86::qword_ptr(x86::rbp, -0x1C0), x86::rax);
      a.mov(x86::rcx, x86::ptr(x86::r13, static_cast<std::int32_t>(kUnloadExceptionTableOff)));
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x1C0));
      frame.call_plain(x86::r11);
      a.test(x86::al, x86::al);
      a.je(failed);
      a.mov(x86::dword_ptr(x86::r13, 8), asmjit::Imm(0));

      // 2. Free the modules this injection loaded.
      a.bind(imports);
      a.mov(x86::eax, x86::dword_ptr(x86::r13));
      a.test(x86::eax, x86::eax);
      a.je(done);
      frame.resolve_export(l_kernel_wide, l_free_name);
      a.test(x86::rax, x86::rax);
      a.je(failed);
      a.mov(x86::qword_ptr(x86::rbp, -0x1B8), x86::rax);

      a.bind(loop);
      a.mov(x86::eax, x86::dword_ptr(x86::r13));
      a.test(x86::eax, x86::eax);
      a.je(done);
      // The count is only decremented after FreeLibrary succeeds: a failed call
      // leaves the HMODULE recorded for a retry.
      a.mov(x86::rcx, x86::ptr(x86::r13, x86::rax, 3, static_cast<std::int32_t>(kUnloadImportsOff) - 8));
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x1B8));
      frame.call_plain(x86::r11);
      a.test(x86::eax, x86::eax);
      a.je(failed);
      a.mov(x86::eax, x86::dword_ptr(x86::r13));
      a.dec(x86::eax);
      a.mov(x86::dword_ptr(x86::r13), x86::eax);
      a.jmp(loop);
    }
    else
    {
      // ebx = unload block; locals: -0x114 = delete fn, -0x118 = FreeLibrary.
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::ebx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::import_rollback_slot)));
      a.test(x86::ebx, x86::ebx);
      a.je(no_block);
      a.mov(x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(kUnloadStatusOff)), asmjit::Imm(0));

      a.cmp(x86::dword_ptr(x86::ebx, 8), asmjit::Imm(0));
      a.je(imports);
      frame.resolve_export(l_ntdll_wide, l_del_name);
      a.test(x86::eax, x86::eax);
      a.je(failed);
      a.mov(x86::dword_ptr(x86::ebp, -0x114), x86::eax);
      a.mov(x86::ecx, x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(kUnloadExceptionTableOff)));
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x114));
      frame.call1(x86::eax, x86::ecx);
      a.test(x86::al, x86::al);
      a.je(failed);
      a.mov(x86::dword_ptr(x86::ebx, 8), asmjit::Imm(0));

      a.bind(imports);
      a.mov(x86::eax, x86::dword_ptr(x86::ebx));
      a.test(x86::eax, x86::eax);
      a.je(done);
      frame.resolve_export(l_kernel_wide, l_free_name);
      a.test(x86::eax, x86::eax);
      a.je(failed);
      a.mov(x86::dword_ptr(x86::ebp, -0x118), x86::eax);

      a.bind(loop);
      a.mov(x86::ecx, x86::dword_ptr(x86::ebx));
      a.test(x86::ecx, x86::ecx);
      a.je(done);
      // The count is only decremented after FreeLibrary succeeds: a failed call
      // leaves the HMODULE recorded for a retry.
      a.mov(x86::ecx, x86::dword_ptr(x86::ebx, x86::ecx, 3, static_cast<std::int32_t>(kUnloadImportsOff) - 8));
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x118));
      frame.call1(x86::eax, x86::ecx);
      a.test(x86::eax, x86::eax);
      a.je(failed);
      a.mov(x86::ecx, x86::dword_ptr(x86::ebx));
      a.dec(x86::ecx);
      a.mov(x86::dword_ptr(x86::ebx), x86::ecx);
      a.jmp(loop);
    }

    a.bind(done);
    a.mov(x86::eax, asmjit::Imm(0));
    a.jmp(publish);
    a.bind(failed);
    // Report a failure but keep the remaining bookkeeping so a later retry
    // still knows what is outstanding.
    if constexpr (Traits::is_x64)
      a.mov(x86::dword_ptr(x86::r13, static_cast<std::int32_t>(kUnloadStatusOff)),
            asmjit::Imm(kUnloadStatusUnsuccessful));
    else
      a.mov(x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(kUnloadStatusOff)),
            asmjit::Imm(kUnloadStatusUnsuccessful));
    a.bind(publish);
    if constexpr (Traits::is_x64)
    {
      a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<std::int32_t>(kUnloadStatusOff)));
    }
    else
    {
      a.mov(x86::eax, x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(kUnloadStatusOff)));
    }
    a.test(x86::eax, x86::eax);
    a.sete(x86::al);
    a.movzx(x86::eax, x86::al);
    a.jmp(after);
    a.bind(no_block);
    a.mov(x86::eax, asmjit::Imm(1));  // nothing recorded: success
    a.bind(after);

    frame.end();
    return label;
  }
};

}  // namespace vein::codegen
