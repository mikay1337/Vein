#pragma once

// ManualMap stage: imports (normal + delay, shared walk).
//
// For each descriptor: FindModuleByName -> LoadLibraryW fallback ->
// GetProcAddress (name or ordinal, forwarder-aware) -> IAT store.
// Failure is STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034) with the Imports stage
// recorded in the execution context.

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
struct MmImportsModule
{
  using requirements = depends_on<FindModuleByNameModule<Traits>, FindExportModule<Traits>,
                                  GetProcAddressModule<Traits>, LoadLibraryModule<Traits>>;
  static constexpr auto symbol = Symbol("ManualMap::Imports");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    namespace x86 = asmjit::x86;
    using Req = mm::ReqOff<Traits>;
    auto& a = cc.assembler();
    auto frame = mm::make_emit(cc);
    auto label = a.new_label();
    frame.bind(label);

    auto load_library = *cc.get_symbol(LoadLibraryModule<Traits>::symbol);
    constexpr std::int32_t kReq = mm::MmEmit<Traits>::kReqSlot;

    if constexpr (Traits::is_x64)
    {
      frame.set_stage(k_stage_imports);

      // Records an HMODULE returned by LoadLibraryW in the host-owned unload
      // block (ManualMapUnloadState), so a failed injection or a release can
      // free exactly the modules this injection loaded. Preserves rax.
      auto emit_record_module = [&]() {
        auto record_done = a.new_label();
        auto record_overflow = a.new_label();
        a.mov(x86::r10, x86::qword_ptr(x86::rbp, kReq));
        a.mov(x86::r11, x86::ptr(x86::r10, static_cast<std::int32_t>(Req::import_rollback_slot)));
        a.test(x86::r11, x86::r11);
        a.je(record_done);
        a.mov(x86::r10d, x86::dword_ptr(x86::r11));
        a.cmp(x86::r10d, asmjit::Imm(static_cast<std::int32_t>(k_max_tracked_imports)));
        a.jae(record_overflow);
        a.mov(x86::ptr(x86::r11, x86::r10, 3, static_cast<std::int32_t>(kUnloadImportsOff)), x86::rax);
        a.inc(x86::r10d);
        a.mov(x86::dword_ptr(x86::r11), x86::r10d);
        a.jmp(record_done);
        a.bind(record_overflow);
        a.inc(x86::dword_ptr(x86::r11, 4));
        a.bind(record_done);
      };

      auto emit_walk = [&](const mm::Walk& w, std::uint32_t req_rva_off) {
        auto walk_done = a.new_label();
        a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
        a.cmp(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(req_rva_off)), asmjit::Imm(0));
        a.je(walk_done);
        a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
        a.mov(x86::rbx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
        a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(req_rva_off)));
        a.lea(x86::rbx, x86::ptr(x86::rbx, x86::rax));
        a.mov(x86::qword_ptr(x86::rbp, -0x50), x86::rbx);  // desc

        auto desc_loop = a.new_label();
        auto desc_done = a.new_label();
        auto fn_loop = a.new_label();
        auto fn_done = a.new_label();
        auto fn_next = a.new_label();
        auto ordinal_path = a.new_label();
        auto ordinal_store = a.new_label();
        auto mod_failed = a.new_label();
        auto proc_fail = a.new_label();
        auto have_mod = a.new_label();

        a.bind(desc_loop);
        a.mov(x86::rbx, x86::qword_ptr(x86::rbp, -0x50));
        a.cmp(x86::dword_ptr(x86::rbx, static_cast<std::int32_t>(w.name_off)), asmjit::Imm(0));
        a.je(desc_done);
        a.cmp(x86::dword_ptr(x86::rbx, static_cast<std::int32_t>(w.iat_off)), asmjit::Imm(0));
        a.je(desc_done);

        // wide name -> [rbp-0x1A0], len -> [rbp-0x1A8]; cap 62 wchars.
        a.lea(x86::r14, x86::ptr(x86::rbp, -0x1A0));
        a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
        a.mov(x86::r13, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
        a.mov(x86::eax, x86::dword_ptr(x86::rbx, static_cast<std::int32_t>(w.name_off)));
        a.lea(x86::r13, x86::ptr(x86::r13, x86::rax));  // ascii name
        a.xor_(x86::ecx, x86::ecx);
        auto copy_loop = a.new_label();
        auto copy_done = a.new_label();
        a.bind(copy_loop);
        a.cmp(x86::ecx, asmjit::Imm(62));
        a.jae(copy_done);
        a.movzx(x86::edx, x86::byte_ptr(x86::r13, x86::rcx));
        a.test(x86::dl, x86::dl);
        a.je(copy_done);
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), x86::dx);
        a.inc(x86::ecx);
        a.jmp(copy_loop);
        a.bind(copy_done);
        a.mov(x86::qword_ptr(x86::rbp, -0x1A8), x86::rcx);
        auto need_suffix = a.new_label();
        auto suffix_done = a.new_label();
        a.cmp(x86::ecx, asmjit::Imm(4));
        a.jb(need_suffix);
        a.mov(x86::edx, x86::ecx);
        a.sub(x86::edx, asmjit::Imm(4));
        a.movzx(x86::eax, x86::word_ptr(x86::r14, x86::rdx, 1));
        a.cmp(x86::eax, asmjit::Imm('.'));
        a.jne(need_suffix);
        a.inc(x86::edx);
        a.movzx(x86::eax, x86::word_ptr(x86::r14, x86::rdx, 1));
        a.or_(x86::eax, asmjit::Imm(32));
        a.cmp(x86::eax, asmjit::Imm('d'));
        a.jne(need_suffix);
        a.inc(x86::edx);
        a.movzx(x86::eax, x86::word_ptr(x86::r14, x86::rdx, 1));
        a.or_(x86::eax, asmjit::Imm(32));
        a.cmp(x86::eax, asmjit::Imm('l'));
        a.jne(need_suffix);
        a.inc(x86::edx);
        a.movzx(x86::eax, x86::word_ptr(x86::r14, x86::rdx, 1));
        a.or_(x86::eax, asmjit::Imm(32));
        a.cmp(x86::eax, asmjit::Imm('l'));
        a.jne(need_suffix);
        a.jmp(suffix_done);
        a.bind(need_suffix);
        a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x1A8));
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), asmjit::Imm('.'));
        a.inc(x86::rcx);
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), asmjit::Imm('d'));
        a.inc(x86::rcx);
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), asmjit::Imm('l'));
        a.inc(x86::rcx);
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), asmjit::Imm('l'));
        a.inc(x86::rcx);
        a.mov(x86::qword_ptr(x86::rbp, -0x1A8), x86::rcx);
        a.bind(suffix_done);
        a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x1A8));
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), asmjit::Imm(0));

        // FindModuleByName -> LoadLibraryW fallback
        a.lea(x86::rcx, x86::ptr(x86::rbp, -0x1A0));
        frame.call_plain(frame.find_module());
        a.test(x86::rax, x86::rax);
        a.jne(have_mod);
        a.lea(x86::rcx, x86::ptr(x86::rbp, -0x1A0));
        frame.call_plain(load_library);
        a.test(x86::rax, x86::rax);
        a.je(mod_failed);
        emit_record_module();
        a.bind(have_mod);
        a.mov(x86::qword_ptr(x86::rbp, -0x68), x86::rax);  // dll_base

        // ILT (rbp-0x58) / IAT (rbp-0x60)
        a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
        a.mov(x86::r12, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
        a.mov(x86::rbx, x86::qword_ptr(x86::rbp, -0x50));
        if (w.ilt_present)
        {
          auto use_ft = a.new_label();
          auto ilt_done = a.new_label();
          a.mov(x86::eax, x86::dword_ptr(x86::rbx, static_cast<std::int32_t>(w.ilt_off)));
          a.test(x86::eax, x86::eax);
          a.je(use_ft);
          a.lea(x86::r12, x86::ptr(x86::r12, x86::rax));
          a.jmp(ilt_done);
          a.bind(use_ft);
          a.mov(x86::eax, x86::dword_ptr(x86::rbx, static_cast<std::int32_t>(w.iat_off)));
          a.lea(x86::r12, x86::ptr(x86::r12, x86::rax));
          a.bind(ilt_done);
        }
        else
        {
          a.mov(x86::eax, x86::dword_ptr(x86::rbx, static_cast<std::int32_t>(w.ilt_off)));
          a.lea(x86::r12, x86::ptr(x86::r12, x86::rax));
        }
        a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
        a.mov(x86::r13, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
        a.mov(x86::eax, x86::dword_ptr(x86::rbx, static_cast<std::int32_t>(w.iat_off)));
        a.lea(x86::r13, x86::ptr(x86::r13, x86::rax));
        a.mov(x86::qword_ptr(x86::rbp, -0x58), x86::r12);
        a.mov(x86::qword_ptr(x86::rbp, -0x60), x86::r13);
        a.mov(x86::qword_ptr(x86::rbp, -0x70), asmjit::Imm(0));  // idx

        a.bind(fn_loop);
        a.mov(x86::r12, x86::qword_ptr(x86::rbp, -0x58));
        a.mov(x86::r15, x86::qword_ptr(x86::rbp, -0x70));
        a.mov(x86::rax, x86::ptr(x86::r12, x86::r15, 3));
        a.test(x86::rax, x86::rax);
        a.je(fn_done);
        a.mov(x86::rcx, asmjit::Imm(static_cast<std::int64_t>(0x8000000000000000ull)));
        a.test(x86::rax, x86::rcx);
        a.jne(ordinal_path);

        // name path: rax = thunk value (RVA) -> name string at base+rax+2
        a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x58));
        a.mov(x86::r15, x86::qword_ptr(x86::rbp, -0x70));
        a.mov(x86::rax, x86::ptr(x86::rax, x86::r15, 3));
        a.mov(x86::r14, x86::qword_ptr(x86::rbp, kReq));
        a.mov(x86::r14, x86::ptr(x86::r14, static_cast<std::int32_t>(Req::image_base)));
        a.lea(x86::r14, x86::ptr(x86::r14, x86::rax));
        a.lea(x86::r14, x86::ptr(x86::r14, 2));
        a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x68));
        a.mov(x86::rdx, x86::r14);
        frame.call_plain(frame.get_proc());
        a.test(x86::rax, x86::rax);
        a.je(proc_fail);
        a.mov(x86::r13, x86::qword_ptr(x86::rbp, -0x60));
        a.mov(x86::r15, x86::qword_ptr(x86::rbp, -0x70));
        a.mov(x86::ptr(x86::r13, x86::r15, 3), x86::rax);
        a.jmp(fn_next);

        a.bind(ordinal_path);
        a.and_(x86::rax, asmjit::Imm(0xFFFF));
        a.mov(x86::r14, x86::rax);                         // ordinal
        a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x68));  // dll base
        a.mov(x86::eax, x86::dword_ptr(x86::rcx, 0x3C));
        a.lea(x86::rdx, x86::ptr(x86::rcx, x86::rax));           // NT headers
        a.lea(x86::rdx, x86::ptr(x86::rdx, 24 + 112));           // PE32+ export entry
        a.mov(x86::eax, x86::dword_ptr(x86::rdx, 0));            // export RVA
        a.mov(x86::r8d, x86::dword_ptr(x86::rdx, 4));            // export size
        a.mov(x86::r9, x86::rax);                                // exp_rva
        a.lea(x86::rdx, x86::ptr(x86::rcx, x86::rax));           // export dir
        a.mov(x86::eax, x86::dword_ptr(x86::rdx, 16));           // Base
        a.sub(x86::r14, x86::rax);                               // index = ord - Base
        a.mov(x86::eax, x86::dword_ptr(x86::rdx, 28));           // funcs RVA
        a.lea(x86::rdx, x86::ptr(x86::rcx, x86::rax));           // funcs[]
        a.mov(x86::eax, x86::dword_ptr(x86::rdx, x86::r14, 2));  // fn RVA
        a.test(x86::eax, x86::eax);
        a.je(proc_fail);
        a.cmp(x86::rax, x86::r9);
        a.jb(ordinal_store);
        a.mov(x86::rdx, x86::rax);
        a.sub(x86::rdx, x86::r9);
        a.cmp(x86::rdx, x86::r8);
        a.jae(ordinal_store);
        // forwarder: string at dll_base + fn RVA (rax)
        a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x68));
        a.lea(x86::rdx, x86::ptr(x86::rdx, x86::rax));
        a.mov(x86::qword_ptr(x86::rbp, -0x78), x86::rdx);  // fwd ptr (api_tmp)
        a.lea(x86::r14, x86::ptr(x86::rbp, -0x1A0));
        a.xor_(x86::ecx, x86::ecx);
        auto fcopy = a.new_label();
        auto fcopy_done = a.new_label();
        a.bind(fcopy);
        a.cmp(x86::ecx, asmjit::Imm(62));
        a.jae(fcopy_done);
        a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x78));
        a.movzx(x86::r10d, x86::byte_ptr(x86::rdx, x86::rcx));
        a.test(x86::r10d, x86::r10d);
        a.je(fcopy_done);
        a.cmp(x86::r10d, asmjit::Imm('.'));
        a.je(fcopy_done);
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), x86::r10w);
        a.inc(x86::ecx);
        a.jmp(fcopy);
        a.bind(fcopy_done);
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), asmjit::Imm('.'));
        a.inc(x86::ecx);
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), asmjit::Imm('d'));
        a.inc(x86::ecx);
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), asmjit::Imm('l'));
        a.inc(x86::ecx);
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), asmjit::Imm('l'));
        a.inc(x86::ecx);
        a.mov(x86::word_ptr(x86::r14, x86::rcx, 1), asmjit::Imm(0));
        a.xor_(x86::ecx, x86::ecx);
        auto fdot = a.new_label();
        auto fdot_found = a.new_label();
        auto fwd_have_mod = a.new_label();
        a.bind(fdot);
        a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x78));
        a.movzx(x86::r10d, x86::byte_ptr(x86::rdx, x86::rcx));
        a.test(x86::r10d, x86::r10d);
        a.je(proc_fail);
        a.cmp(x86::r10d, asmjit::Imm('.'));
        a.je(fdot_found);
        a.inc(x86::ecx);
        a.jmp(fdot);
        a.bind(fdot_found);
        a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x78));
        a.lea(x86::r11, x86::ptr(x86::rdx, x86::rcx, 0, 1));  // func name
        a.mov(x86::qword_ptr(x86::rbp, -0x98), x86::r11);     // fwd_name
        a.lea(x86::rcx, x86::ptr(x86::rbp, -0x1A0));
        frame.call_plain(frame.find_module());
        a.test(x86::rax, x86::rax);
        a.jne(fwd_have_mod);
        // Forwarder target is an API-set name (e.g. api-ms-win-core-synch-*)
        // that is NOT in PEB->Ldr: load it, exactly like the descriptor path.
        a.lea(x86::rcx, x86::ptr(x86::rbp, -0x1A0));
        frame.call_plain(load_library);
        a.test(x86::rax, x86::rax);
        a.je(proc_fail);
        emit_record_module();
        a.bind(fwd_have_mod);
        a.mov(x86::rcx, x86::rax);
        a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x98));
        frame.call_plain(frame.get_proc());
        a.test(x86::rax, x86::rax);
        a.je(proc_fail);
        a.mov(x86::r13, x86::qword_ptr(x86::rbp, -0x60));
        a.mov(x86::r15, x86::qword_ptr(x86::rbp, -0x70));
        a.mov(x86::ptr(x86::r13, x86::r15, 3), x86::rax);
        a.jmp(fn_next);

        a.bind(ordinal_store);
        a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x68));
        a.lea(x86::rax, x86::ptr(x86::rcx, x86::rax));
        a.mov(x86::r13, x86::qword_ptr(x86::rbp, -0x60));
        a.mov(x86::r15, x86::qword_ptr(x86::rbp, -0x70));
        a.mov(x86::ptr(x86::r13, x86::r15, 3), x86::rax);

        a.bind(fn_next);
        a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x70));
        a.inc(x86::rax);
        a.mov(x86::qword_ptr(x86::rbp, -0x70), x86::rax);
        a.jmp(fn_loop);

        a.bind(proc_fail);
        frame.fail_with(0xC0000034);  // STATUS_OBJECT_NAME_NOT_FOUND
        a.bind(mod_failed);
        frame.fail_with(0xC0000034);

        a.bind(fn_done);
        a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x50));
        a.add(x86::rax, asmjit::Imm(static_cast<std::int32_t>(w.stride)));
        a.mov(x86::qword_ptr(x86::rbp, -0x50), x86::rax);
        a.jmp(desc_loop);

        a.bind(desc_done);
        a.jmp(walk_done);
        a.bind(walk_done);
      };

      emit_walk(mm::Walk{20, 12, 0, 16, true}, Req::import_rva);
      emit_walk(mm::Walk{32, 4, 16, 12, false}, Req::delay_rva);
    }
    else
    {
      frame.set_stage(k_stage_imports);

      // x86 counterpart of the x64 recorder: preserves eax (module base) and
      // uses ecx/edx as scratch right after the LoadLibraryW call.
      auto emit_record_module = [&]() {
        auto record_done = a.new_label();
        auto record_overflow = a.new_label();
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, kReq));
        a.mov(x86::edx, x86::dword_ptr(x86::ecx, static_cast<std::int32_t>(Req::import_rollback_slot)));
        a.test(x86::edx, x86::edx);
        a.je(record_done);
        a.mov(x86::ecx, x86::dword_ptr(x86::edx));
        a.cmp(x86::ecx, asmjit::Imm(static_cast<std::int32_t>(k_max_tracked_imports)));
        a.jae(record_overflow);
        a.mov(x86::dword_ptr(x86::edx, x86::ecx, 3, static_cast<std::int32_t>(kUnloadImportsOff)), x86::eax);
        a.inc(x86::ecx);
        a.mov(x86::dword_ptr(x86::edx), x86::ecx);
        a.jmp(record_done);
        a.bind(record_overflow);
        a.inc(x86::dword_ptr(x86::edx, 4));
        a.bind(record_done);
      };

      auto emit_walk = [&](const mm::Walk& w, std::uint32_t req_rva_off) {
        auto walk_done = a.new_label();
        a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
        a.cmp(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(req_rva_off)), asmjit::Imm(0));
        a.je(walk_done);
        a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
        a.mov(x86::ebx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::image_base)));
        a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(req_rva_off)));
        a.lea(x86::ebx, x86::ptr(x86::ebx, x86::eax));
        a.mov(x86::dword_ptr(x86::ebp, -0x18), x86::ebx);  // desc

        auto desc_loop = a.new_label();
        auto desc_done = a.new_label();
        auto fn_loop = a.new_label();
        auto fn_done = a.new_label();
        auto fn_next = a.new_label();
        auto ordinal_path = a.new_label();
        auto ordinal_store = a.new_label();
        auto mod_failed = a.new_label();
        auto proc_fail = a.new_label();
        auto have_mod = a.new_label();

        a.bind(desc_loop);
        a.mov(x86::ebx, x86::dword_ptr(x86::ebp, -0x18));
        a.cmp(x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(w.name_off)), asmjit::Imm(0));
        a.je(desc_done);
        a.cmp(x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(w.iat_off)), asmjit::Imm(0));
        a.je(desc_done);

        // wide name -> [ebp-0xF0], len -> [ebp-0x70]
        a.lea(x86::esi, x86::ptr(x86::ebp, -0xF0));
        a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
        a.mov(x86::edi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::image_base)));
        a.mov(x86::eax, x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(w.name_off)));
        a.lea(x86::edi, x86::ptr(x86::edi, x86::eax));
        a.xor_(x86::ecx, x86::ecx);
        auto copy_loop = a.new_label();
        auto copy_done = a.new_label();
        a.bind(copy_loop);
        a.cmp(x86::ecx, asmjit::Imm(62));
        a.jae(copy_done);
        a.movzx(x86::edx, x86::byte_ptr(x86::edi, x86::ecx));
        a.test(x86::dl, x86::dl);
        a.je(copy_done);
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), x86::dx);
        a.inc(x86::ecx);
        a.jmp(copy_loop);
        a.bind(copy_done);
        a.mov(x86::dword_ptr(x86::ebp, -0x70), x86::ecx);
        auto need_suffix = a.new_label();
        auto suffix_done = a.new_label();
        a.cmp(x86::ecx, asmjit::Imm(4));
        a.jb(need_suffix);
        a.mov(x86::edx, x86::ecx);
        a.sub(x86::edx, asmjit::Imm(4));
        a.movzx(x86::eax, x86::word_ptr(x86::esi, x86::edx, 1));
        a.cmp(x86::eax, asmjit::Imm('.'));
        a.jne(need_suffix);
        a.inc(x86::edx);
        a.movzx(x86::eax, x86::word_ptr(x86::esi, x86::edx, 1));
        a.or_(x86::eax, asmjit::Imm(32));
        a.cmp(x86::eax, asmjit::Imm('d'));
        a.jne(need_suffix);
        a.inc(x86::edx);
        a.movzx(x86::eax, x86::word_ptr(x86::esi, x86::edx, 1));
        a.or_(x86::eax, asmjit::Imm(32));
        a.cmp(x86::eax, asmjit::Imm('l'));
        a.jne(need_suffix);
        a.inc(x86::edx);
        a.movzx(x86::eax, x86::word_ptr(x86::esi, x86::edx, 1));
        a.or_(x86::eax, asmjit::Imm(32));
        a.cmp(x86::eax, asmjit::Imm('l'));
        a.jne(need_suffix);
        a.jmp(suffix_done);
        a.bind(need_suffix);
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x70));
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('.'));
        a.inc(x86::ecx);
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('d'));
        a.inc(x86::ecx);
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('l'));
        a.inc(x86::ecx);
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('l'));
        a.inc(x86::ecx);
        a.mov(x86::dword_ptr(x86::ebp, -0x70), x86::ecx);
        a.bind(suffix_done);
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x70));
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm(0));

        // FindModuleByName -> LoadLibraryW fallback
        a.lea(x86::eax, x86::ptr(x86::ebp, -0xF0));
        frame.call_sib1(frame.find_module(), x86::eax);
        a.test(x86::eax, x86::eax);
        a.jne(have_mod);
        a.lea(x86::eax, x86::ptr(x86::ebp, -0xF0));
        frame.call_sib1(load_library, x86::eax);
        a.test(x86::eax, x86::eax);
        a.je(mod_failed);
        emit_record_module();
        a.bind(have_mod);
        a.mov(x86::dword_ptr(x86::ebp, -0x24), x86::eax);  // dll_base

        // ILT (ebp-0x1C) / IAT (ebp-0x20)
        a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
        a.mov(x86::esi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::image_base)));
        a.mov(x86::ebx, x86::dword_ptr(x86::ebp, -0x18));
        if (w.ilt_present)
        {
          auto use_ft = a.new_label();
          auto ilt_done = a.new_label();
          a.mov(x86::eax, x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(w.ilt_off)));
          a.test(x86::eax, x86::eax);
          a.je(use_ft);
          a.lea(x86::esi, x86::ptr(x86::esi, x86::eax));
          a.jmp(ilt_done);
          a.bind(use_ft);
          a.mov(x86::eax, x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(w.iat_off)));
          a.lea(x86::esi, x86::ptr(x86::esi, x86::eax));
          a.bind(ilt_done);
        }
        else
        {
          a.mov(x86::eax, x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(w.ilt_off)));
          a.lea(x86::esi, x86::ptr(x86::esi, x86::eax));
        }
        a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
        a.mov(x86::edi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::image_base)));
        a.mov(x86::eax, x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(w.iat_off)));
        a.lea(x86::edi, x86::ptr(x86::edi, x86::eax));
        a.mov(x86::dword_ptr(x86::ebp, -0x1C), x86::esi);
        a.mov(x86::dword_ptr(x86::ebp, -0x20), x86::edi);
        a.mov(x86::dword_ptr(x86::ebp, -0x28), asmjit::Imm(0));  // idx

        a.bind(fn_loop);
        a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x1C));
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x28));
        a.mov(x86::eax, x86::dword_ptr(x86::esi, x86::ecx, 2));
        a.test(x86::eax, x86::eax);
        a.je(fn_done);
        a.test(x86::eax, asmjit::Imm(0x80000000));
        a.jne(ordinal_path);

        // name path: eax = thunk RVA -> name at base+eax+2
        a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x1C));
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x28));
        a.mov(x86::eax, x86::dword_ptr(x86::esi, x86::ecx, 2));
        a.mov(x86::edx, x86::dword_ptr(x86::ebp, kReq));
        a.mov(x86::edx, x86::dword_ptr(x86::edx, static_cast<std::int32_t>(Req::image_base)));
        a.lea(x86::edx, x86::ptr(x86::edx, x86::eax));
        a.lea(x86::edx, x86::ptr(x86::edx, 2));
        a.mov(x86::dword_ptr(x86::ebp, -0x2C), x86::edx);  // name ptr (api_tmp)
        a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x24));
        a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x2C));
        frame.call_sib2(frame.get_proc(), x86::eax, x86::edx);
        a.test(x86::eax, x86::eax);
        a.je(proc_fail);
        a.mov(x86::edi, x86::dword_ptr(x86::ebp, -0x20));
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x28));
        a.mov(x86::dword_ptr(x86::edi, x86::ecx, 2), x86::eax);
        a.jmp(fn_next);

        a.bind(ordinal_path);
        // eax = ordinal (low 16). Locals: api_tmp(-0x2C)=ordinal, save exp_rva/size
        // in -0x24/-0x64 (free), fun RVA lands in eax.
        a.and_(x86::eax, asmjit::Imm(0xFFFF));
        a.mov(x86::dword_ptr(x86::ebp, -0x2C), x86::eax);  // ordinal
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x24));  // dll base
        a.mov(x86::eax, x86::dword_ptr(x86::ecx, 0x3C));
        a.lea(x86::edx, x86::ptr(x86::ecx, x86::eax));     // NT headers
        a.lea(x86::edx, x86::ptr(x86::edx, 24 + 96));      // PE32 export entry
        a.mov(x86::eax, x86::dword_ptr(x86::edx, 0));      // export RVA
        a.mov(x86::dword_ptr(x86::ebp, -0x40), x86::eax);  // exp_rva
        a.mov(x86::eax, x86::dword_ptr(x86::edx, 4));      // export size
        a.mov(x86::dword_ptr(x86::ebp, -0x44), x86::eax);  // exp_size
        a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x40));
        a.lea(x86::edx, x86::ptr(x86::ecx, x86::eax));           // export dir
        a.mov(x86::eax, x86::dword_ptr(x86::edx, 16));           // Base
        a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x24));        // dll base (keep)
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x2C));        // ordinal
        a.sub(x86::ecx, x86::eax);                               // index
        a.mov(x86::eax, x86::dword_ptr(x86::edx, 28));           // funcs RVA
        a.lea(x86::edx, x86::ptr(x86::esi, x86::eax));           // funcs[]
        a.mov(x86::eax, x86::dword_ptr(x86::edx, x86::ecx, 2));  // fn RVA
        a.test(x86::eax, x86::eax);
        a.je(proc_fail);
        a.cmp(x86::eax, x86::dword_ptr(x86::ebp, -0x40));
        a.jb(ordinal_store);
        a.mov(x86::ecx, x86::eax);
        a.sub(x86::ecx, x86::dword_ptr(x86::ebp, -0x40));  // fn RVA - exp RVA
        a.cmp(x86::ecx, x86::dword_ptr(x86::ebp, -0x44));  // vs exp size
        a.jae(ordinal_store);
        // Forwarder (rare for ordinal imports): string at dll_base+eax (eax=fn RVA).
        // Resolve like the name path: parse "DLL.Func" -> wide -> FindModuleByName
        // (-> LoadLibraryW fallback) -> GetProcAddress. Scratch: wide buf
        // [ebp-0xF0], fwd ptr -> [ebp-0x3C].
        a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x24));
        a.lea(x86::edx, x86::ptr(x86::edx, x86::eax));
        a.mov(x86::dword_ptr(x86::ebp, -0x3C), x86::edx);  // fwd ptr
        a.lea(x86::esi, x86::ptr(x86::ebp, -0xF0));
        a.xor_(x86::ecx, x86::ecx);
        auto fcopy = a.new_label();
        auto fcopy_done = a.new_label();
        a.bind(fcopy);
        a.cmp(x86::ecx, asmjit::Imm(62));
        a.jae(fcopy_done);
        a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x3C));
        a.movzx(x86::edx, x86::byte_ptr(x86::edx, x86::ecx));
        a.test(x86::edx, x86::edx);
        a.je(fcopy_done);
        a.cmp(x86::edx, asmjit::Imm('.'));
        a.je(fcopy_done);
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), x86::dx);
        a.inc(x86::ecx);
        a.jmp(fcopy);
        a.bind(fcopy_done);
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('.'));
        a.inc(x86::ecx);
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('d'));
        a.inc(x86::ecx);
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('l'));
        a.inc(x86::ecx);
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('l'));
        a.inc(x86::ecx);
        a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm(0));
        a.xor_(x86::ecx, x86::ecx);
        auto fdot = a.new_label();
        auto fdot_found = a.new_label();
        auto fwd_have_mod = a.new_label();
        a.bind(fdot);
        a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x3C));
        a.movzx(x86::edx, x86::byte_ptr(x86::edx, x86::ecx));
        a.test(x86::edx, x86::edx);
        a.je(proc_fail);
        a.cmp(x86::edx, asmjit::Imm('.'));
        a.je(fdot_found);
        a.inc(x86::ecx);
        a.jmp(fdot);
        a.bind(fdot_found);
        a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x3C));
        a.lea(x86::edx, x86::ptr(x86::edx, x86::ecx, 0, 1));  // func name
        a.mov(x86::dword_ptr(x86::ebp, -0x2C), x86::edx);     // name (api_tmp reuse)
        a.lea(x86::eax, x86::ptr(x86::ebp, -0xF0));
        frame.call_sib1(frame.find_module(), x86::eax);
        a.test(x86::eax, x86::eax);
        a.jne(fwd_have_mod);
        a.lea(x86::eax, x86::ptr(x86::ebp, -0xF0));
        frame.call_sib1(load_library, x86::eax);
        a.test(x86::eax, x86::eax);
        a.je(proc_fail);
        emit_record_module();
        a.bind(fwd_have_mod);
        a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x2C));
        frame.call_sib2(frame.get_proc(), x86::eax, x86::edx);
        a.test(x86::eax, x86::eax);
        a.je(proc_fail);
        a.mov(x86::edi, x86::dword_ptr(x86::ebp, -0x20));
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x28));
        a.mov(x86::dword_ptr(x86::edi, x86::ecx, 2), x86::eax);
        a.jmp(fn_next);

        a.bind(ordinal_store);
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x24));
        a.lea(x86::eax, x86::ptr(x86::ecx, x86::eax));
        a.mov(x86::edi, x86::dword_ptr(x86::ebp, -0x20));
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x28));
        a.mov(x86::dword_ptr(x86::edi, x86::ecx, 2), x86::eax);

        a.bind(fn_next);
        a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x28));
        a.inc(x86::eax);
        a.mov(x86::dword_ptr(x86::ebp, -0x28), x86::eax);
        a.jmp(fn_loop);

        a.bind(proc_fail);
        frame.fail_with(0xC0000034);
        a.bind(mod_failed);
        frame.fail_with(0xC0000034);

        a.bind(fn_done);
        a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x18));
        a.add(x86::eax, asmjit::Imm(static_cast<std::int32_t>(w.stride)));
        a.mov(x86::dword_ptr(x86::ebp, -0x18), x86::eax);
        a.jmp(desc_loop);

        a.bind(desc_done);
        a.jmp(walk_done);
        a.bind(walk_done);
      };

      emit_walk(mm::Walk{20, 12, 0, 16, true}, Req::import_rva);
      emit_walk(mm::Walk{32, 4, 16, 12, false}, Req::delay_rva);
    }

    frame.return_image_base();
    frame.end();
    return label;
  }
};

}  // namespace vein::codegen
