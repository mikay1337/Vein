#pragma once

// ManualMap stage: TLS cleanup (injection-thread scoped) + success marker.
//
// ManualMap installs the TLS block only for the injection thread. Leaving the
// slot populated lets the loader free the block at thread exit; the chunk is
// then freed a second time (observed 0xC0000374 heap fastfail on the injected
// thread). Clear the slot and free the block ourselves before returning.
// Limitation (same as legacy Injector): TLS of the mapped image is then only
// guaranteed during the injection itself.
//
// The block/index come from the request (published by the TLS stage), so the
// loader-owned path (both zero) never touches a loader-owned TLS node.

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
struct MmTlsCleanupModule
{
  using requirements = depends_on<FindModuleByNameModule<Traits>, GetProcAddressModule<Traits>>;
  static constexpr auto symbol = Symbol("ManualMap::TlsCleanup");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    namespace x86 = asmjit::x86;
    using Req = mm::ReqOff<Traits>;
    auto& a = cc.assembler();
    auto frame = mm::make_emit(cc);
    auto label = a.new_label();
    frame.bind(label);
    constexpr std::int32_t kReq = mm::MmEmit<Traits>::kReqSlot;

    const auto kernel_wide = to_wide("kernel32.dll");
    auto l_kernel_wide = cc.embed_data(kernel_wide.data(), kernel_wide.size() * sizeof(wchar_t));
    auto l_getheap_name = cc.embed_data(mm::cstr_bytes("GetProcessHeap").data(),
                                        mm::cstr_bytes("GetProcessHeap").size());
    auto l_heapfree_name = cc.embed_data(mm::cstr_bytes("HeapFree").data(),
                                         mm::cstr_bytes("HeapFree").size());

    auto cleanup_done = a.new_label();

    if constexpr (Traits::is_x64)
    {
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.cmp(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(Req::tls_rva)), asmjit::Imm(0));
      a.je(cleanup_done);
      a.mov(x86::rax, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::tls_block)));
      a.test(x86::rax, x86::rax);
      a.je(cleanup_done);
      // array[idx] = 0
      mm::load_teb_self<Traits>(cc);
      a.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(Traits::teb_tls_pointer_offset)));
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::rcx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::tls_index)));
      a.mov(x86::qword_ptr(x86::rdx, x86::rcx, 3), asmjit::Imm(0));
      // HeapFree(GetProcessHeap(), 0, block). resolve_export (two nested
      // calls) clobbers every volatile register incl. r11, so park HeapFree
      // in the api_tmp local [rbp-0x78] across the GetProcessHeap resolve.
      // The slot is already cleared, so a resolve failure only leaks the
      // block instead of corrupting the TEB.
      frame.resolve_export(l_kernel_wide, l_heapfree_name);
      a.test(x86::rax, x86::rax);
      a.je(cleanup_done);
      a.mov(x86::qword_ptr(x86::rbp, -0x78), x86::rax);  // HeapFree ptr
      frame.resolve_export(l_kernel_wide, l_getheap_name);
      a.test(x86::rax, x86::rax);
      a.je(cleanup_done);
      frame.call_plain(x86::rax);  // rax = GetProcessHeap()
      a.mov(x86::rcx, x86::rax);   // heap
      a.xor_(x86::edx, x86::edx);  // flags
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::r8, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::tls_block)));
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x78));
      frame.call_plain(x86::r11);  // HeapFree(heap, 0, block)
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, kReq));
      a.mov(x86::qword_ptr(x86::rax, static_cast<std::int32_t>(Req::tls_block)), asmjit::Imm(0));
    }
    else
    {
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.cmp(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::tls_rva)), asmjit::Imm(0));
      a.je(cleanup_done);
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::tls_block)));
      a.test(x86::eax, x86::eax);
      a.je(cleanup_done);
      // array[idx] = 0
      mm::load_teb_self<Traits>(cc);
      a.mov(x86::edx, x86::ptr(x86::eax, static_cast<std::int32_t>(Traits::teb_tls_pointer_offset)));
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::tls_index)));
      a.mov(x86::dword_ptr(x86::edx, x86::ecx, 2), asmjit::Imm(0));
      // HeapFree(GetProcessHeap(), 0, block): park HeapFree in [ebp-0x30]
      // (cb_cursor, dead now) across the GetProcessHeap resolve.
      frame.resolve_export(l_kernel_wide, l_heapfree_name);
      a.test(x86::eax, x86::eax);
      a.je(cleanup_done);
      a.mov(x86::dword_ptr(x86::ebp, -0x30), x86::eax);  // HeapFree ptr
      frame.resolve_export(l_kernel_wide, l_getheap_name);
      a.test(x86::eax, x86::eax);
      a.je(cleanup_done);
      a.call(x86::eax);  // eax = GetProcessHeap()
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::edx, x86::dword_ptr(x86::edx, static_cast<std::int32_t>(Req::tls_block)));
      a.mov(x86::ecx, asmjit::Imm(0));  // flags
      a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x30));
      frame.call3(x86::esi, x86::eax, x86::ecx, x86::edx);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, kReq));
      a.mov(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::tls_block)), asmjit::Imm(0));
    }
    a.bind(cleanup_done);

    frame.set_stage(k_stage_done);
    frame.return_image_base();
    frame.end(true);  // final composed stage: release the loader lock on success too
    return label;
  }
};

}  // namespace vein::codegen
