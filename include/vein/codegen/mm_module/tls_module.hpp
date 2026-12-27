#pragma once

// ManualMap stage: TLS (loader-owned with manual fallback).
//
// Loader-owned path (M9.6): the host allocates a zeroed dummy
// LDR_DATA_TABLE_ENTRY page with only DllBase set, not linked into PEB->Ldr.
// This stage gates &LdrpHandleTlsData (inside ntdll, host-verified prologue),
// calls it with the dummy entry, walks LdrpTlsList and nulls the found
// LDRP_TLS_ENTRY.ModuleEntry so the host may free the dummy page, marks the
// loader-owned state slot, and runs the TLS callbacks explicitly with
// (base, DLL_PROCESS_ATTACH, nullptr).
//
// Fallback (gate mismatch / handler failure): manual current-thread setup:
// HeapAlloc(template + SizeOfZeroFill, HEAP_ZERO_MEMORY), copy the template,
// write the TLS index into
// *AddressOfIndex, install the block in TEB.ThreadLocalStoragePointer[idx]
// (first free of the first 64 slots), run each non-null callback.
//
// Cross-stage state: the manual block/index are published in the request
// (tls_block/tls_index) so the cleanup stage can release them after DllMain.
// The loader-owned path leaves both zero.

#include <cstdint>

#include "vein/codegen/api_modules.hpp"
#include "vein/codegen/compiler.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/codegen/mm_module/mm_frame.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

// HeapAlloc flag: zero the whole allocation. The manual path copies only the
// raw template, so the SizeOfZeroFill tail exists only when the allocator
// zeroes it (P0-2).
inline constexpr std::int32_t kHeapZeroMemory = 0x00000008;

template <class Traits>
struct MmTlsModule
{
  using requirements = depends_on<FindModuleByNameModule<Traits>, GetProcAddressModule<Traits>>;
  static constexpr auto symbol = Symbol("ManualMap::Tls");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    namespace x86 = asmjit::x86;
    using Req = mm::ReqOff<Traits>;
    auto& a = cc.assembler();
    auto frame = mm::make_emit(cc);
    auto label = a.new_label();
    frame.bind(label);
    constexpr std::int32_t kReq = mm::MmEmit<Traits>::kReqSlot;
    constexpr std::uint32_t kTlsCallbacks = mm::tls_callbacks_offset(Traits::is_x64);

    const auto kernel_wide = to_wide("kernel32.dll");
    auto l_kernel_wide = cc.embed_data(kernel_wide.data(), kernel_wide.size() * sizeof(wchar_t));
    auto l_getheap_name =
        cc.embed_data(mm::cstr_bytes("GetProcessHeap").data(), mm::cstr_bytes("GetProcessHeap").size());
    auto l_heapalloc_name = cc.embed_data(mm::cstr_bytes("HeapAlloc").data(), mm::cstr_bytes("HeapAlloc").size());
    auto l_heapfree_name = cc.embed_data(mm::cstr_bytes("HeapFree").data(), mm::cstr_bytes("HeapFree").size());

    if constexpr (Traits::is_x64)
    {
      frame.set_stage(k_stage_tls);
      auto tls_done = a.new_label();
      auto tls_fail = a.new_label();
      auto manual_tls = a.new_label();
      auto loader_fail = a.new_label();
      // Manual-path locals start clean: block == 0 means the post-DllMain
      // cleanup skips (loader-owned path never allocates a block).
      a.mov(x86::qword_ptr(x86::rbp, -0x90), asmjit::Imm(0));  // block
      a.mov(x86::qword_ptr(x86::rbp, -0x70), asmjit::Imm(0));  // idx
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.cmp(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(Req::tls_rva)), asmjit::Imm(0));
      a.je(tls_done);

      // ---- Dummy LDR_DATA_TABLE_ENTRY + gated LdrpHandleTlsData ----------
      // The host allocates a zeroed page and writes only DllBase (+0x30); the
      // entry is NOT linked into PEB->Ldr because the loader only needs
      // DllBase to find the TLS directory and real loader traversals must
      // never see a partially initialised entry.
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::r13, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_entry)));
      a.mov(x86::r14, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_gate)));
      a.mov(x86::r15, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_tls_list)));
      a.mov(x86::rbx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_ntdll_base)));
      a.test(x86::r13, x86::r13);
      a.je(manual_tls);
      a.test(x86::r14, x86::r14);
      a.je(manual_tls);
      a.test(x86::r15, x86::r15);
      a.je(manual_tls);
      a.test(x86::rbx, x86::rbx);
      a.je(manual_tls);
      // In-target gate: handler inside ntdll and host-verified prologue.
      a.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_ntdll_size)));
      a.cmp(x86::r14, x86::rbx);
      a.jb(manual_tls);
      a.add(x86::rdx, x86::rbx);
      a.cmp(x86::r14, x86::rdx);
      a.jae(manual_tls);
      a.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_prologue)));
      a.mov(x86::rcx, x86::ptr(x86::r14));
      a.cmp(x86::rcx, x86::rdx);
      a.jne(manual_tls);

      // LdrpHandleTlsData(dummy): allocates the TLS block, installs it in the
      // CURRENT thread TEB slot and appends a LDRP_TLS_ENTRY to LdrpTlsList.
      // It runs no callbacks and returns 0 on success and on early exit, so
      // success is proven by finding our node in the list, not by eax.
      a.mov(x86::rcx, x86::r13);
      frame.call_plain(x86::r14);
      a.test(x86::eax, x86::eax);
      a.js(loader_fail);

      // Walk LdrpTlsList for the node whose ModuleEntry == dummy (x64: +0x38).
      a.mov(x86::rbx, x86::ptr(x86::r15));  // first node
      auto tls_walk = a.new_label();
      auto tls_found = a.new_label();
      a.bind(tls_walk);
      a.test(x86::rbx, x86::rbx);
      a.je(loader_fail);
      a.cmp(x86::rbx, x86::r15);
      a.je(loader_fail);
      a.cmp(x86::qword_ptr(x86::rbx, static_cast<std::int32_t>(Traits::tls_entry_module_offset)), x86::r13);
      a.je(tls_found);
      a.mov(x86::rbx, x86::ptr(x86::rbx));  // Flink
      a.jmp(tls_walk);
      a.bind(tls_found);
      // Detach: keep the loader node, drop the pointer to the dummy page that
      // the host frees after this stub returns.
      //
      // M9 C3: when a verified LdrpReleaseTlsEntry is available the node will
      // be released later, and the releaser finds it *by* ModuleEntry == entry
      // (LdrpFindTlsEntry). Zeroing the field would make the node unreachable
      // and leak it forever, so the detach is skipped on that path; the dummy
      // page then stays owned by the result until the rollback runs.
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.cmp(x86::qword_ptr(x86::rax, static_cast<std::int32_t>(Req::loader_release_gate)), asmjit::Imm(0));
      auto keep_entry = a.new_label();
      a.jne(keep_entry);
      a.mov(x86::qword_ptr(x86::rbx, static_cast<std::int32_t>(Traits::tls_entry_module_offset)), asmjit::Imm(0));
      a.bind(keep_entry);
      auto tls_state_done = a.new_label();
      // Tell the host the image must stay resident.
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::r15, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_state_slot)));
      a.test(x86::r15, x86::r15);
      a.je(tls_state_done);
      a.mov(x86::qword_ptr(x86::r15), asmjit::Imm(1));  // loader-owned adopted
      a.bind(tls_state_done);

      // The loader installs the TLS block but runs no callbacks; run them
      // explicitly (base, DLL_PROCESS_ATTACH, nullptr).
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::rbx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(Req::tls_rva)));
      a.lea(x86::rbx, x86::ptr(x86::rbx, x86::rax));  // tls dir
      a.mov(x86::r13, x86::ptr(x86::rbx, static_cast<std::int32_t>(kTlsCallbacks)));
      auto ld_cb_loop = a.new_label();
      auto ld_cb_done = a.new_label();
      a.bind(ld_cb_loop);
      a.test(x86::r13, x86::r13);
      a.je(ld_cb_done);
      a.mov(x86::r11, x86::ptr(x86::r13));
      a.test(x86::r11, x86::r11);
      a.je(ld_cb_done);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::rcx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
      a.mov(x86::edx, asmjit::Imm(1));
      a.xor_(x86::r8d, x86::r8d);
      frame.call_plain(x86::r11);
      a.add(x86::r13, 8);
      a.jmp(ld_cb_loop);
      a.bind(ld_cb_done);
      a.jmp(tls_done);

      a.bind(loader_fail);
      // Handler failed or left no node of ours: use the manual TLS path.
      a.jmp(manual_tls);

      a.bind(manual_tls);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::r13, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(Req::tls_rva)));
      a.lea(x86::r13, x86::ptr(x86::r13, x86::rax));
      a.mov(x86::qword_ptr(x86::rbp, -0x88), x86::r13);  // tls dir

      // templ = End(0x08)-Start(0x00); total = templ + SizeOfZeroFill(0x20)
      a.mov(x86::rax, x86::ptr(x86::r13, 8));
      a.sub(x86::rax, x86::ptr(x86::r13, 0));
      a.mov(x86::qword_ptr(x86::rbp, -0x1B0), x86::rax);  // templ size
      a.mov(x86::eax, x86::dword_ptr(x86::r13, 0x20));
      a.add(x86::rax, x86::qword_ptr(x86::rbp, -0x1B0));
      a.mov(x86::qword_ptr(x86::rbp, -0x1B8), x86::rax);       // total
      a.mov(x86::qword_ptr(x86::rbp, -0x90), asmjit::Imm(0));  // block = 0

      auto have_block = a.new_label();
      a.test(x86::rax, x86::rax);
      a.je(have_block);
      // heap = GetProcessHeap(); block = HeapAlloc(heap, HEAP_ZERO_MEMORY, total)
      // HEAP_ZERO_MEMORY is required: only `templ` bytes are copied below, so
      // the SizeOfZeroFill tail must come from the allocator (P0-2).
      frame.resolve_export(l_kernel_wide, l_getheap_name);
      a.test(x86::rax, x86::rax);
      a.je(tls_fail);
      a.mov(x86::r11, x86::rax);
      frame.call_plain(x86::r11);
      a.mov(x86::qword_ptr(x86::rbp, -0x78), x86::rax);  // heap (api_tmp)
      frame.resolve_export(l_kernel_wide, l_heapalloc_name);
      a.test(x86::rax, x86::rax);
      a.je(tls_fail);
      a.mov(x86::r11, x86::rax);
      a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x78));
      a.mov(x86::edx, asmjit::Imm(kHeapZeroMemory));
      a.mov(x86::r8, x86::qword_ptr(x86::rbp, -0x1B8));
      frame.call_plain(x86::r11);
      a.test(x86::rax, x86::rax);
      a.je(tls_fail);
      a.mov(x86::qword_ptr(x86::rbp, -0x90), x86::rax);  // block
      // rep movsb: rcx=templ, rsi=StartAddressOfRawData, rdi=block.
      // rsi/rdi are saved by our prologue; req is in [rbp+kReq] (safe).
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x88));
      a.mov(x86::rsi, x86::ptr(x86::rax, 0));
      a.mov(x86::rdi, x86::qword_ptr(x86::rbp, -0x90));
      a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x1B0));
      a.cld();
      a.db(0xF3);  // REP prefix
      a.movsb();
      a.bind(have_block);

      // Find first free slot of TEB.ThreadLocalStoragePointer[0..63].
      // ThreadLocalStoragePointer is itself a pointer to a heap array
      // (TEB+0x58); dereference it before indexing (verified live).
      mm::load_teb_self<Traits>(cc);
      a.mov(x86::rbx, x86::ptr(x86::rax, static_cast<std::int32_t>(Traits::teb_tls_pointer_offset)));
      a.mov(x86::qword_ptr(x86::rbp, -0x70), asmjit::Imm(0));  // idx (reuse)
      auto slot_loop = a.new_label();
      auto slot_found = a.new_label();
      auto slot_fail = a.new_label();
      a.bind(slot_loop);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x70));
      a.cmp(x86::rax, asmjit::Imm(64));
      a.jae(slot_fail);
      a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x70));
      a.mov(x86::rax, x86::ptr(x86::rbx, x86::rdx, 3));
      a.test(x86::rax, x86::rax);
      a.je(slot_found);
      a.inc(x86::qword_ptr(x86::rbp, -0x70));
      a.jmp(slot_loop);
      a.bind(slot_fail);
      // P1-1: the block is allocated already but never published (the publish
      // block sits after tls_done), so release it here instead of leaking it.
      // api_tmp [rbp-0x78] is dead on this path and parks the HeapFree pointer
      // across the GetProcessHeap resolve.
      frame.resolve_export(l_kernel_wide, l_heapfree_name);
      a.test(x86::rax, x86::rax);
      a.je(tls_fail);
      a.mov(x86::qword_ptr(x86::rbp, -0x78), x86::rax);
      frame.resolve_export(l_kernel_wide, l_getheap_name);
      a.test(x86::rax, x86::rax);
      a.je(tls_fail);
      frame.call_plain(x86::rax);  // rax = GetProcessHeap()
      a.mov(x86::rcx, x86::rax);
      a.xor_(x86::edx, x86::edx);
      a.mov(x86::r8, x86::qword_ptr(x86::rbp, -0x90));  // block
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x78));
      frame.call_plain(x86::r11);  // HeapFree(heap, 0, block)
      a.mov(x86::qword_ptr(x86::rbp, -0x90), asmjit::Imm(0));
      a.jmp(tls_fail);
      a.bind(slot_found);
      // *AddressOfIndex = idx ; TlsSlots[idx] = block
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x88));
      a.mov(x86::rdx, x86::ptr(x86::rax, 16));  // AddressOfIndex
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x70));
      a.mov(x86::ptr(x86::rdx, 0), x86::rax);
      mm::load_teb_self<Traits>(cc);
      a.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(Traits::teb_tls_pointer_offset)));
      a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x70));
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x90));
      a.mov(x86::ptr(x86::rdx, x86::rcx, 3), x86::rax);
      // Callbacks: cursor = [dir+0x18]; while *cursor != NULL: cb(base,1,null)
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x88));
      a.mov(x86::rax, x86::ptr(x86::rax, 24));
      a.mov(x86::qword_ptr(x86::rbp, -0x80), x86::rax);  // cb cursor
      auto cb_loop = a.new_label();
      auto cb_done = a.new_label();
      a.bind(cb_loop);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x80));
      a.test(x86::rax, x86::rax);
      a.je(cb_done);
      a.mov(x86::rax, x86::ptr(x86::rax, 0));
      a.test(x86::rax, x86::rax);
      a.je(cb_done);
      a.mov(x86::qword_ptr(x86::rbp, -0x78), x86::rax);  // cb fn (api_tmp)
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::rcx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
      a.mov(x86::edx, asmjit::Imm(1));
      a.xor_(x86::r8d, x86::r8d);
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x78));
      frame.call_plain(x86::r11);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x80));
      a.add(x86::rax, asmjit::Imm(static_cast<std::int32_t>(Traits::pointer_size)));
      a.mov(x86::qword_ptr(x86::rbp, -0x80), x86::rax);
      a.jmp(cb_loop);
      a.bind(cb_done);
      a.jmp(tls_done);
      a.bind(tls_fail);
      frame.fail_with(0xC0000184);  // STATUS_DLL_INIT_FAILED
      a.bind(tls_done);

      // Publish manual block/index to the request (0 for loader-owned TLS).
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x90));
      a.mov(x86::ptr(x86::rax, static_cast<std::int32_t>(Req::tls_block)), x86::rcx);
      a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x70));
      a.mov(x86::ptr(x86::rax, static_cast<std::int32_t>(Req::tls_index)), x86::rcx);
    }
    else
    {
      frame.set_stage(k_stage_tls);
      auto tls_done = a.new_label();
      auto tls_fail = a.new_label();
      auto manual_tls = a.new_label();
      auto loader_fail = a.new_label();
      // Manual-path block/idx start clean (loader path leaves them 0 so the
      // post-DllMain cleanup never touches a loader-owned TLS node).
      a.mov(x86::dword_ptr(x86::ebp, -0x38), asmjit::Imm(0));  // block
      a.mov(x86::dword_ptr(x86::ebp, -0x28), asmjit::Imm(0));  // idx
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.cmp(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::tls_rva)), asmjit::Imm(0));
      a.je(tls_done);

      // ---- Dummy LDR_DATA_TABLE_ENTRY + gated LdrpHandleTlsData ----------
      // The host allocates a zeroed page and writes only DllBase; the entry is
      // NOT linked into PEB->Ldr (the loader needs DllBase to find the TLS
      // directory, and real loader traversals must never see a partial entry).
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::edi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_entry)));
      a.test(x86::edi, x86::edi);
      a.je(manual_tls);
      a.mov(x86::dword_ptr(x86::ebp, -0x120), x86::edi);  // entry
      a.mov(x86::esi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_gate)));
      a.test(x86::esi, x86::esi);
      a.je(manual_tls);
      a.mov(x86::dword_ptr(x86::ebp, -0x124), x86::esi);  // gate
      a.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_tls_list)));
      a.test(x86::edx, x86::edx);
      a.je(manual_tls);
      a.mov(x86::dword_ptr(x86::ebp, -0x12C), x86::edx);  // &LdrpTlsList
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_ntdll_base)));
      a.test(x86::ecx, x86::ecx);
      a.je(manual_tls);
      // In-target gate: handler inside ntdll and stable prologue bytes match.
      // x86 handlers start with push-imm32 whose immediate is relocated in
      // memory, so only the first 4 bytes are comparable.
      a.mov(x86::ebx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_ntdll_size)));
      a.cmp(x86::esi, x86::ecx);
      a.jb(manual_tls);
      a.add(x86::ebx, x86::ecx);
      a.cmp(x86::esi, x86::ebx);
      a.jae(manual_tls);
      a.mov(x86::ebx, x86::dword_ptr(x86::esi));
      a.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_prologue)));
      a.cmp(x86::ebx, x86::edx);
      a.jne(manual_tls);

      // LdrpHandleTlsData(entry): allocates the TLS block, installs it in the
      // current thread TEB slot and appends a LDRP_TLS_ENTRY to LdrpTlsList.
      // It runs no callbacks and returns 0 on both success and early exit, so
      // success is proven by finding our node in the list, not by eax.
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x120));
      a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x124));
      a.call(x86::esi);
      a.test(x86::eax, x86::eax);
      a.js(loader_fail);

      // Walk LdrpTlsList for the node whose ModuleEntry == dummy entry.
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x12C));
      a.mov(x86::ebx, x86::dword_ptr(x86::edx));  // first node
      auto tls_walk = a.new_label();
      auto tls_found = a.new_label();
      a.bind(tls_walk);
      a.test(x86::ebx, x86::ebx);
      a.je(loader_fail);
      a.cmp(x86::ebx, x86::edx);
      a.je(loader_fail);
      a.mov(x86::edi, x86::dword_ptr(x86::ebp, -0x120));
      a.cmp(x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(Traits::tls_entry_module_offset)), x86::edi);
      a.je(tls_found);
      a.mov(x86::ebx, x86::dword_ptr(x86::ebx));  // Flink
      a.jmp(tls_walk);
      a.bind(tls_found);
      // Detach: the loader keeps the node (TLS index + copied directory) but
      // must never dereference the dummy page, which the host frees later.
      // M9 C3: skipped when a verified releaser exists - it locates the node
      // through ModuleEntry == entry (see the x64 note above).
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.cmp(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_release_gate)), asmjit::Imm(0));
      auto keep_entry = a.new_label();
      a.jne(keep_entry);
      a.mov(x86::dword_ptr(x86::ebx, static_cast<std::int32_t>(Traits::tls_entry_module_offset)), asmjit::Imm(0));
      a.bind(keep_entry);
      auto tls_state_done = a.new_label();
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_state_slot)));
      a.test(x86::edx, x86::edx);
      a.je(tls_state_done);
      a.mov(x86::dword_ptr(x86::edx), asmjit::Imm(1));  // loader-owned adopted
      a.bind(tls_state_done);

      // Run TLS callbacks explicitly (base, DLL_PROCESS_ATTACH, nullptr).
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::edi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::image_base)));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::tls_rva)));
      a.lea(x86::edi, x86::ptr(x86::edi, x86::eax));  // tls dir
      a.mov(x86::esi, x86::dword_ptr(x86::edi, static_cast<std::int32_t>(kTlsCallbacks)));
      a.mov(x86::dword_ptr(x86::ebp, -0x30), x86::esi);  // cb cursor
      auto ld_cb_loop = a.new_label();
      auto ld_cb_done = a.new_label();
      a.bind(ld_cb_loop);
      a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x30));
      a.test(x86::esi, x86::esi);
      a.je(ld_cb_done);
      a.mov(x86::esi, x86::dword_ptr(x86::esi));  // cb fn
      a.test(x86::esi, x86::esi);
      a.je(ld_cb_done);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::image_base)));  // base
      a.mov(x86::edi, asmjit::Imm(1));                                                        // reason
      a.xor_(x86::edx, x86::edx);                                                             // reserved
      frame.call3(x86::esi, x86::ecx, x86::edi, x86::edx);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x30));
      a.add(x86::eax, asmjit::Imm(4));
      a.mov(x86::dword_ptr(x86::ebp, -0x30), x86::eax);
      a.jmp(ld_cb_loop);
      a.bind(ld_cb_done);
      a.jmp(tls_done);

      a.bind(loader_fail);
      // Handler failed or left no node of ours: use the manual TLS path.
      a.jmp(manual_tls);

      a.bind(manual_tls);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::edi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::image_base)));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::tls_rva)));
      a.lea(x86::edi, x86::ptr(x86::edi, x86::eax));
      a.mov(x86::dword_ptr(x86::ebp, -0x34), x86::edi);  // tls dir

      // templ = End(0x04)-Start(0x00); total = templ + SizeOfZeroFill(0x10)
      a.mov(x86::eax, x86::dword_ptr(x86::edi, 4));
      a.sub(x86::eax, x86::dword_ptr(x86::edi, 0));
      a.mov(x86::dword_ptr(x86::ebp, -0x6C), x86::eax);  // templ
      a.mov(x86::eax, x86::dword_ptr(x86::edi, 0x10));
      a.add(x86::eax, x86::dword_ptr(x86::ebp, -0x6C));
      a.mov(x86::dword_ptr(x86::ebp, -0x68), x86::eax);        // total
      a.mov(x86::dword_ptr(x86::ebp, -0x38), asmjit::Imm(0));  // block

      auto have_block = a.new_label();
      a.test(x86::eax, x86::eax);
      a.je(have_block);
      // heap = GetProcessHeap(); block = HeapAlloc(heap, HEAP_ZERO_MEMORY, total)
      // HEAP_ZERO_MEMORY is required: only `templ` bytes are copied below, so
      // the SizeOfZeroFill tail must come from the allocator (P0-2).
      frame.resolve_export(l_kernel_wide, l_getheap_name);
      a.test(x86::eax, x86::eax);
      a.je(tls_fail);
      a.mov(x86::esi, x86::eax);
      a.call(x86::esi);                                  // 0 args
      a.mov(x86::dword_ptr(x86::ebp, -0x2C), x86::eax);  // heap
      frame.resolve_export(l_kernel_wide, l_heapalloc_name);
      a.test(x86::eax, x86::eax);
      a.je(tls_fail);
      a.mov(x86::esi, x86::eax);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x2C));  // heap
      a.mov(x86::ecx, asmjit::Imm(kHeapZeroMemory));     // flags
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x68));  // total
      frame.call3(x86::esi, x86::eax, x86::ecx, x86::edx);
      a.test(x86::eax, x86::eax);
      a.je(tls_fail);
      a.mov(x86::dword_ptr(x86::ebp, -0x38), x86::eax);  // block
      // rep movsb: ecx=templ, esi=src(Start), edi=block. esi/edi saved by prologue.
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x34));
      a.mov(x86::esi, x86::dword_ptr(x86::eax, 0));
      a.mov(x86::edi, x86::dword_ptr(x86::ebp, -0x38));
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x6C));
      a.cld();
      a.db(0xF3);  // REP prefix
      a.movsb();
      a.bind(have_block);
      // Find first free slot of TEB.ThreadLocalStoragePointer[0..63] (fs base).
      // ThreadLocalStoragePointer (TEB+0x2C) is a pointer to a heap array;
      // dereference it before indexing (verified live).
      mm::load_teb_self<Traits>(cc);
      a.mov(x86::esi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Traits::teb_tls_pointer_offset)));
      a.mov(x86::dword_ptr(x86::ebp, -0x28), asmjit::Imm(0));  // idx (reuse)
      auto slot_loop = a.new_label();
      auto slot_found = a.new_label();
      auto slot_fail = a.new_label();
      a.bind(slot_loop);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x28));
      a.cmp(x86::eax, asmjit::Imm(64));
      a.jae(slot_fail);
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x28));
      a.mov(x86::eax, x86::dword_ptr(x86::esi, x86::ecx, 2));
      a.test(x86::eax, x86::eax);
      a.je(slot_found);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x28));
      a.inc(x86::eax);
      a.mov(x86::dword_ptr(x86::ebp, -0x28), x86::eax);
      a.jmp(slot_loop);
      a.bind(slot_found);
      // *AddressOfIndex = idx ; TlsSlots[idx] = block
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x34));
      a.mov(x86::edx, x86::dword_ptr(x86::eax, 8));  // AddressOfIndex
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x28));
      a.mov(x86::dword_ptr(x86::edx, 0), x86::eax);
      mm::load_teb_self<Traits>(cc);
      a.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Traits::teb_tls_pointer_offset)));
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x28));
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x38));
      a.mov(x86::dword_ptr(x86::edx, x86::ecx, 2), x86::eax);
      // Callbacks at dir+0x0C: while *cursor != 0: cb(base, 1, 0)
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x34));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, 12));
      a.mov(x86::dword_ptr(x86::ebp, -0x30), x86::eax);  // cb cursor
      auto cb_loop = a.new_label();
      auto cb_done = a.new_label();
      a.bind(cb_loop);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x30));
      a.test(x86::eax, x86::eax);
      a.je(cb_done);
      a.mov(x86::eax, x86::dword_ptr(x86::eax, 0));
      a.test(x86::eax, x86::eax);
      a.je(cb_done);
      a.mov(x86::esi, x86::eax);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::image_base)));  // base
      a.mov(x86::edx, asmjit::Imm(0));                                                        // reserved
      a.mov(x86::edi, asmjit::Imm(1));                                                        // reason
      frame.call3(x86::esi, x86::ecx, x86::edi, x86::edx);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x30));
      a.add(x86::eax, asmjit::Imm(4));
      a.mov(x86::dword_ptr(x86::ebp, -0x30), x86::eax);
      a.jmp(cb_loop);
      a.bind(cb_done);
      a.jmp(tls_done);
      a.bind(slot_fail);
      // P1-1: the block is allocated already but never published, so release it
      // here instead of leaking it. The heap handle from [ebp-0x2C] survives
      // the resolve_export (a stack local).
      frame.resolve_export(l_kernel_wide, l_heapfree_name);
      a.test(x86::eax, x86::eax);
      a.je(tls_fail);
      a.mov(x86::esi, x86::eax);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x2C));  // heap
      a.mov(x86::ecx, asmjit::Imm(0));                   // flags
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x38));  // block
      frame.call3(x86::esi, x86::eax, x86::ecx, x86::edx);
      a.mov(x86::dword_ptr(x86::ebp, -0x38), asmjit::Imm(0));
      a.jmp(tls_fail);
      a.bind(tls_fail);
      frame.fail_with(0xC0000184);
      a.bind(tls_done);

      // Publish manual block/index to the request (0 for loader-owned TLS).
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x38));
      a.mov(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::tls_block)), x86::ecx);
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x28));
      a.mov(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::tls_index)), x86::ecx);
    }

    frame.return_image_base();
    frame.end();
    return label;
  }
};

}  // namespace vein::codegen
