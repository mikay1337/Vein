#pragma once

// ManualMap finishing shellcode (PRD FR-7, milestones M4).
//
// The HOST has already done the memory-only stages before this stub runs:
// allocate SizeOfImage, copy headers+sections, apply base relocations,
// regenerate __security_cookie, normalize in-image VA fields (TLS
// directory, delay-import descriptors, callbacks) and flip the image to
// RW. The in-target tail of the pipeline is what remains, and it must run
// in-target because it resolves the TARGET's own modules/exports and calls
// target code:
//
//   Imports     normal then delay (shared walk): FindModuleByName ->
//               LoadLibraryW fallback -> GetProcAddress (name or ordinal,
//               forwarder-aware) -> IAT store.
//   Exception   x64 only: RtlAddFunctionTable(base+except_rva, size/12,
//               base) resolved in-target from ntdll. x86: conservative
//               no-op (no RUNTIME_FUNCTION under SEH; documented limit).
//   Tls         manual current-thread setup: HeapAlloc(template+zero-fill),
//               copy template, write the TLS index into *AddressOfIndex,
//               install the block in TEB.ThreadLocalStoragePointer[idx]
//               (first free of the first 64 slots), invoke each non-null
//               callback (image_base, DLL_PROCESS_ATTACH, nullptr).
//   Protect     (host-side, see injection_host.cpp - runs after this stub
//               succeeds, before DllMain would be too late... no: sections
//               are protected host-side BEFORE the stub runs; the stub's
//               own stages never execute code from the mapped image.)
//   DllMain     entry(image_base, 1 /*PROCESS_ATTACH*/, reserved); FALSE
//               fails with stage DllMain.
//
// Before each stage the current MapStage value is written into the
// execution context (stage@0x0C); on failure the NTSTATUS is written into
// context.nt_status and the stub returns 0. Success returns image_base.
//
// State discipline: all durable values live in a stack frame (x64 rbp-based,
// x86 ebp-based) and are RELOADED after every call; no register is assumed
// preserved across a sibling/API call. The x64 frame explicitly realigns
// rsp (`and rsp,-16`, anchor in rbp) because the entry alignment differs
// between the NtCreateThreadEx and ThreadHijack paths.
//
// Contract: BasicExecution "routine(argument)": x64 Win64 rcx=&request,
// x86 stdcall ret 4. The request block is embedded in the stub .data page
// (symbol ManualMapRequest) and patched by the deploy hook.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <asmjit/core.h>
#include <asmjit/x86.h>

#include "vein/codegen/api_modules.hpp"
#include "vein/codegen/compiler.hpp"
#include "vein/codegen/execution_modules.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/codegen/resolver.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

namespace detail
{

inline auto cstr_bytes(const char* text) -> std::vector<char>
{
  std::vector<char> out;
  for (const char* p = text; *p != '\0'; ++p)
    out.push_back(*p);
  out.push_back('\0');
  return out;
}

// Absolute TEB-based pointer load: rax = PEB pointer (gs:[0x60] x64 /
// fs:[0x30] x86, i.e. TEB.ProcessEnvironmentBlock; gs:[0x30]/fs:[0x18] are
// TEB.Self), then caller offsets into it.
template <class Traits>
void load_teb(Compiler<Traits>& cc)
{
  auto& a = cc.assembler();
  namespace x86 = asmjit::x86;
  auto mem = asmjit::x86::Mem(static_cast<std::uint64_t>(Traits::teb_offset),
                              static_cast<std::uint32_t>(Traits::pointer_size));
  if constexpr (Traits::is_x64)
  {
    mem.set_segment(asmjit::x86::gs);
    a.mov(x86::rax, mem);
  }
  else
  {
    mem.set_segment(asmjit::x86::fs);
    a.mov(x86::eax, mem);
  }
}

// rax/eax = TEB base itself (TEB.Self: gs:[0x30] x64 / fs:[0x18] x86).
// NOTE: TEB.ThreadLocalStoragePointer (Traits::teb_tls_pointer_offset) is a
// pointer to a heap array of PVOID[64]; it is NOT inline in the TEB and
// NOT in the PEB -- verified live. Dereference it before indexing.
template <class Traits>
void load_teb_self(Compiler<Traits>& cc)
{
  auto& a = cc.assembler();
  namespace x86 = asmjit::x86;
  constexpr std::uint32_t k_self_offset = Traits::is_x64 ? 0x30 : 0x18;
  auto mem = asmjit::x86::Mem(static_cast<std::uint64_t>(k_self_offset),
                              static_cast<std::uint32_t>(Traits::pointer_size));
  if constexpr (Traits::is_x64)
  {
    mem.set_segment(asmjit::x86::gs);
    a.mov(x86::rax, mem);
  }
  else
  {
    mem.set_segment(asmjit::x86::fs);
    a.mov(x86::eax, mem);
  }
}

}  // namespace detail

// ---------------------------------------------------------------------------
// ManualMapModule: the in-target tail (argument = &ManualMapRequest).
// ---------------------------------------------------------------------------
template <class Traits>
struct ManualMapModule
{
  using requirements = depends_on<FindModuleByNameModule<Traits>, FindExportModule<Traits>,
                                  GetProcAddressModule<Traits>, LoadLibraryModule<Traits>>;
  static constexpr auto symbol = Symbol("ManualMap");

  // ManualMapRequest<Traits> offsets (mirrored in manual_map_types.hpp).
  static constexpr std::uint32_t kReqImageBase = 0x00;
  static constexpr std::uint32_t kReqImportRva = Traits::is_x64 ? 0x20 : 0x18;
  static constexpr std::uint32_t kReqDelayRva = Traits::is_x64 ? 0x28 : 0x20;
  static constexpr std::uint32_t kReqExceptRva = Traits::is_x64 ? 0x30 : 0x28;
  static constexpr std::uint32_t kReqExceptSize = Traits::is_x64 ? 0x34 : 0x2C;
  static constexpr std::uint32_t kReqTlsRva = Traits::is_x64 ? 0x38 : 0x30;
  static constexpr std::uint32_t kReqCookieVa = Traits::is_x64 ? 0x40 : 0x38;
  static constexpr std::uint32_t kReqEntry = Traits::is_x64 ? 0x48 : 0x3C;
  static constexpr std::uint32_t kReqReserved = Traits::is_x64 ? 0x50 : 0x40;
  static constexpr std::uint32_t kReqContext = Traits::is_x64 ? 0x58 : 0x44;
  static constexpr std::uint32_t kReqDllMainResult = Traits::is_x64 ? 0x60 : 0x48;
  static constexpr std::uint32_t kReqStatusSlot = Traits::is_x64 ? 0x68 : 0x4C;
  // M9.6 loader-owned TLS fields (append-only; 0 when the gate did not match).
  static constexpr std::uint32_t kReqLoaderEntry = Traits::is_x64 ? 0x78 : 0x54;
  static constexpr std::uint32_t kReqLoaderAuxBase = Traits::is_x64 ? 0x80 : 0x58;
  static constexpr std::uint32_t kReqLoaderAuxSize = Traits::is_x64 ? 0x88 : 0x5C;
  static constexpr std::uint32_t kReqLoaderGate = Traits::is_x64 ? 0x90 : 0x60;
  static constexpr std::uint32_t kReqLoaderStateSlot = Traits::is_x64 ? 0x98 : 0x64;
  static constexpr std::uint32_t kReqLoaderNtdllBase = Traits::is_x64 ? 0xA0 : 0x68;
  static constexpr std::uint32_t kReqLoaderNtdllSize = Traits::is_x64 ? 0xA8 : 0x6C;
  static constexpr std::uint32_t kReqLoaderPrologue = Traits::is_x64 ? 0xB0 : 0x70;
  // M10 option bitmask (vein::OptionsType); only RunUnderLdrLock is read here.
  static constexpr std::uint32_t kReqOptions = Traits::is_x64 ? 0x70 : 0x50;
  static constexpr std::uint32_t kOptRunUnderLdrLock = 1u << 20;
  // TLS directory callback-array offset (PE32: +0x0C, PE32+: +0x18).
  static constexpr std::uint32_t kTlsCallbacks = Traits::is_x64 ? 0x18 : 0x0C;

  // RemoteExecutionContext<Traits> offsets.
  static constexpr std::uint32_t kCtxStage = 0x0C;
  static constexpr std::uint32_t kCtxNtStatus = Traits::is_x64 ? 0x38 : 0x24;

  // Descriptor walk variants. Normal: stride 20, Name@12, OFT@0 (FT fallback),
  // FT@16. Delay (host-normalized to RVA): stride 32, Name@4, INT@16, IAT@12.
  struct Walk
  {
    std::uint32_t stride;
    std::uint32_t name_off;
    std::uint32_t ilt_off;
    std::uint32_t iat_off;
    bool ilt_present;
  };

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;

    const auto ntdll_wide = to_wide("ntdll.dll");
    auto l_ntdll_wide = cc.embed_data(ntdll_wide.data(), ntdll_wide.size() * sizeof(wchar_t));
    const auto kernel_wide = to_wide("kernel32.dll");
    auto l_kernel_wide = cc.embed_data(kernel_wide.data(), kernel_wide.size() * sizeof(wchar_t));
    auto l_rtl_name = cc.embed_data(detail::cstr_bytes("RtlAddFunctionTable").data(),
                                    detail::cstr_bytes("RtlAddFunctionTable").size());
    auto l_getheap_name =
        cc.embed_data(detail::cstr_bytes("GetProcessHeap").data(), detail::cstr_bytes("GetProcessHeap").size());
    auto l_heapalloc_name =
        cc.embed_data(detail::cstr_bytes("HeapAlloc").data(), detail::cstr_bytes("HeapAlloc").size());
    auto l_heapfree_name =
        cc.embed_data(detail::cstr_bytes("HeapFree").data(), detail::cstr_bytes("HeapFree").size());
    auto l_ldrlock_name =
        cc.embed_data(detail::cstr_bytes("LdrLockLoaderLock").data(),
                      detail::cstr_bytes("LdrLockLoaderLock").size());
    auto l_ldrunlock_name =
        cc.embed_data(detail::cstr_bytes("LdrUnlockLoaderLock").data(),
                      detail::cstr_bytes("LdrUnlockLoaderLock").size());

    const ManualMapRequest<Traits> zero_req{};
    (void)cc.embed_data(k_symbol_manual_map_request, &zero_req, sizeof(zero_req));

    if constexpr (Traits::is_x64)
    {
      return emit_x64(cc, l_ntdll_wide, l_rtl_name, l_kernel_wide, l_getheap_name, l_heapalloc_name,
                      l_heapfree_name, l_ldrlock_name, l_ldrunlock_name);
    }
    else
    {
      return emit_x86(cc, l_ntdll_wide, l_kernel_wide, l_getheap_name, l_heapalloc_name, l_heapfree_name,
                      l_ldrlock_name, l_ldrunlock_name);
    }
  }

 private:
  // =======================================================================
  // x64 body. Frame (rbp-anchored, after explicit realign):
  //   push rbp; mov rbp,rsp; push rbx,rsi,rdi,r12,r13,r14,r15
  //   and rsp,-16; sub rsp,0x180   (rsp%16==0; before each `call` sub 40)
  // Locals (rbp-relative):
  //   req       -0x08   desc      -0x10   ilt       -0x18   iat       -0x20
  //   dll_base  -0x28   idx       -0x30   api_tmp   -0x38   tls_cb    -0x40
  //   tls_dir   -0x48   block     -0x50   reserved  -0x58
  //   wide buf  -0x160..-0x60 (0x100 bytes: 62 cap + suffix)
  //   namelen   -0x168  templsz   -0x170  total     -0x178
  // =======================================================================
  static auto emit_x64(Compiler<Traits>& cc, asmjit::Label l_ntdll_wide, asmjit::Label l_rtl_name,
                       asmjit::Label l_kernel_wide, asmjit::Label l_getheap_name,
                       asmjit::Label l_heapalloc_name, asmjit::Label l_heapfree_name,
                       asmjit::Label l_ldrlock_name, asmjit::Label l_ldrunlock_name) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;

    auto find_module = *cc.get_symbol(FindModuleByNameModule<Traits>::symbol);
    auto find_export = *cc.get_symbol(FindExportModule<Traits>::symbol);
    auto get_proc = *cc.get_symbol(GetProcAddressModule<Traits>::symbol);
    auto load_library = *cc.get_symbol(LoadLibraryModule<Traits>::symbol);

    const auto label = a.new_label();
    a.bind(label);

    a.push(x86::rbp);
    a.mov(x86::rbp, x86::rsp);
    a.push(x86::rbx);
    a.push(x86::rsi);
    a.push(x86::rdi);
    a.push(x86::r12);
    a.push(x86::r13);
    a.push(x86::r14);
    a.push(x86::r15);
    a.and_(x86::rsp, asmjit::Imm(-16));
    // Frame must extend BELOW the lowest local (rbp-0x1B8; wide-name buffer
    // at rbp-0x1A0). The old sub 0x1C0 left rsp inside that region, so every
    // nested call clobbered locals below rsp -- zeroing the saved return
    // address (RIP=0 after the epilogue).
    a.sub(x86::rsp, asmjit::Imm(0x220));
    a.mov(x86::qword_ptr(x86::rbp, -0x48), x86::rcx);  // req

    auto epilogue = a.new_label();
    auto fail_with = [&](std::int32_t ntstatus) {
      auto skip1 = a.new_label();
      auto skip2 = a.new_label();
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::rax, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqContext)));
      a.test(x86::rax, x86::rax);
      a.je(skip1);
      a.mov(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kCtxNtStatus)), asmjit::Imm(ntstatus));
      a.bind(skip1);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqStatusSlot)));
      a.test(x86::rdx, x86::rdx);
      a.je(skip2);
      a.mov(x86::dword_ptr(x86::rdx, 0), asmjit::Imm(ntstatus));
      a.bind(skip2);
      a.xor_(x86::eax, x86::eax);
      a.jmp(epilogue);
    };
    auto set_stage = [&](std::uint32_t stage) {
      auto skip = a.new_label();
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::rax, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqContext)));
      a.test(x86::rax, x86::rax);
      a.je(skip);
      a.mov(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kCtxStage)),
            asmjit::Imm(static_cast<std::int32_t>(stage)));
      a.bind(skip);
    };
    // Sibling/API call: rsp%16==0 after and/sub above; sub 32 -> rsp%16==0 at call (Win64).
    auto call_plain = [&](auto target) {
      a.sub(x86::rsp, asmjit::Imm(32));
      a.call(target);
      a.add(x86::rsp, asmjit::Imm(32));
    };
    auto resolve_export = [&](asmjit::Label wide_label, asmjit::Label name_label) {
      a.lea(x86::rcx, x86::ptr(wide_label));
      call_plain(find_module);
      a.mov(x86::rcx, x86::rax);
      a.lea(x86::rdx, x86::ptr(name_label));
      // get_proc, not find_export: kernel32 exports may be forwarded.
      call_plain(get_proc);
    };

    // ---------------- Loader lock (M9) ----------------
    // LdrLockLoaderLock/LdrUnlockLoaderLock are resolved from the target's
    // ntdll through the normal export walk (never hardcoded addresses). The
    // cookie and unlock function live in the frame; the epilogue releases the
    // lock on every return path (success and fail_with alike).
    // Locals: cookie rbp-0x1C0, held rbp-0x1C8, unlock_fn rbp-0x1D0,
    //         lock_fn rbp-0x1D8, disposition rbp-0x1E0.
    a.mov(x86::dword_ptr(x86::rbp, -0x1C8), asmjit::Imm(0));
    set_stage(k_stage_loader_lock);
    {
      auto lock_done = a.new_label();
      auto lock_fail = a.new_label();
      // M10: ManualMapOptions::RunUnderLdrLock gates the lock. When the bit
      // is clear `held` stays 0 so the epilogue skips LdrUnlockLoaderLock.
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.test(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kReqOptions)),
             asmjit::Imm(static_cast<std::int32_t>(kOptRunUnderLdrLock)));
      a.je(lock_done);
      resolve_export(l_ntdll_wide, l_ldrlock_name);
      a.test(x86::rax, x86::rax);
      a.je(lock_fail);
      a.mov(x86::qword_ptr(x86::rbp, -0x1D8), x86::rax);
      resolve_export(l_ntdll_wide, l_ldrunlock_name);
      a.test(x86::rax, x86::rax);
      a.je(lock_fail);
      a.mov(x86::qword_ptr(x86::rbp, -0x1D0), x86::rax);
      a.mov(x86::dword_ptr(x86::rbp, -0x1E0), asmjit::Imm(0));
      a.xor_(x86::ecx, x86::ecx);                    // Flags = 0
      a.lea(x86::rdx, x86::ptr(x86::rbp, -0x1E0));   // Disposition*
      a.lea(x86::r8, x86::ptr(x86::rbp, -0x1C0));    // Cookie*
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x1D8));
      call_plain(x86::r11);
      a.test(x86::eax, x86::eax);
      a.js(lock_fail);
      a.mov(x86::dword_ptr(x86::rbp, -0x1C8), asmjit::Imm(1));
      a.jmp(lock_done);
      a.bind(lock_fail);
      fail_with(static_cast<std::int32_t>(0xC0000001u));  // STATUS_UNSUCCESSFUL
      a.bind(lock_done);
    }

    // ---------------- Imports walk (shared) ----------------
    auto emit_walk = [&](const Walk& w, std::uint32_t req_rva_off) {
      auto walk_done = a.new_label();
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.cmp(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(req_rva_off)), asmjit::Imm(0));
      a.je(walk_done);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::rbx, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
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

      // wide name -> [rbp-0x160], len -> [rbp-0x168]; cap 62 wchars.
      a.lea(x86::r14, x86::ptr(x86::rbp, -0x1A0));
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::r13, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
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
      call_plain(find_module);
      a.test(x86::rax, x86::rax);
      a.jne(have_mod);
      a.lea(x86::rcx, x86::ptr(x86::rbp, -0x1A0));
      call_plain(load_library);
      a.test(x86::rax, x86::rax);
      a.je(mod_failed);
      a.bind(have_mod);
      a.mov(x86::qword_ptr(x86::rbp, -0x68), x86::rax);  // dll_base

      // ILT (rbp-0x58) / IAT (rbp-0x60)
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::r12, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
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
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::r13, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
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
      a.mov(x86::r14, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::r14, x86::ptr(x86::r14, static_cast<std::int32_t>(kReqImageBase)));
      a.lea(x86::r14, x86::ptr(x86::r14, x86::rax));
      a.lea(x86::r14, x86::ptr(x86::r14, 2));
      a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x68));
      a.mov(x86::rdx, x86::r14);
      call_plain(get_proc);
      a.test(x86::rax, x86::rax);
      a.je(proc_fail);
      a.mov(x86::r13, x86::qword_ptr(x86::rbp, -0x60));
      a.mov(x86::r15, x86::qword_ptr(x86::rbp, -0x70));
      a.mov(x86::ptr(x86::r13, x86::r15, 3), x86::rax);
      a.jmp(fn_next);

      a.bind(ordinal_path);
      a.and_(x86::rax, asmjit::Imm(0xFFFF));
      a.mov(x86::r14, x86::rax);  // ordinal
      a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x68));  // dll base
      a.mov(x86::eax, x86::dword_ptr(x86::rcx, 0x3C));
      a.lea(x86::rdx, x86::ptr(x86::rcx, x86::rax));  // NT headers
      a.lea(x86::rdx, x86::ptr(x86::rdx, 24 + 112));  // PE32+ export entry
      a.mov(x86::eax, x86::dword_ptr(x86::rdx, 0));   // export RVA
      a.mov(x86::r8d, x86::dword_ptr(x86::rdx, 4));   // export size
      a.mov(x86::r9, x86::rax);                       // exp_rva
      a.lea(x86::rdx, x86::ptr(x86::rcx, x86::rax));  // export dir
      a.mov(x86::eax, x86::dword_ptr(x86::rdx, 16));  // Base
      a.sub(x86::r14, x86::rax);                      // index = ord - Base
      a.mov(x86::eax, x86::dword_ptr(x86::rdx, 28));  // funcs RVA
      a.lea(x86::rdx, x86::ptr(x86::rcx, x86::rax));  // funcs[]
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
      a.mov(x86::qword_ptr(x86::rbp, -0x98), x86::r11);  // fwd_name (save across calls)
      a.lea(x86::rcx, x86::ptr(x86::rbp, -0x1A0));
      call_plain(find_module);
      a.test(x86::rax, x86::rax);
      a.je(proc_fail);
      a.mov(x86::rcx, x86::rax);
      a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x98));
      call_plain(get_proc);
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
      fail_with(0xC0000034);  // STATUS_OBJECT_NAME_NOT_FOUND
      a.bind(mod_failed);
      fail_with(0xC0000034);

      a.bind(fn_done);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x50));
      a.add(x86::rax, asmjit::Imm(static_cast<std::int32_t>(w.stride)));
      a.mov(x86::qword_ptr(x86::rbp, -0x50), x86::rax);
      a.jmp(desc_loop);

      a.bind(desc_done);
      a.jmp(walk_done);
      a.bind(walk_done);
    };

    set_stage(k_stage_imports);
    emit_walk(Walk{20, 12, 0, 16, true}, kReqImportRva);
    emit_walk(Walk{32, 4, 16, 12, false}, kReqDelayRva);

    // ---------------- Exception (x64) ----------------
    set_stage(k_stage_exception);
    {
      auto exc_done = a.new_label();
      auto exc_fail = a.new_label();
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.cmp(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kReqExceptRva)), asmjit::Imm(0));
      a.je(exc_done);
      a.cmp(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kReqExceptSize)), asmjit::Imm(0));
      a.je(exc_done);
      resolve_export(l_ntdll_wide, l_rtl_name);
      a.mov(x86::qword_ptr(x86::rbp, -0x78), x86::rax);  // rtl fn (api_tmp)
      a.test(x86::rax, x86::rax);
      a.je(exc_fail);
      // rcx = base+except_rva, rdx = size/12, r8 = base
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::r8, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::rcx, x86::r8);
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kReqExceptRva)));
      a.lea(x86::rcx, x86::ptr(x86::rcx, x86::rax));
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kReqExceptSize)));
      a.cdq();
      a.mov(x86::r9d, asmjit::Imm(12));  // r9d, not ecx: rcx holds the table ptr
      a.idiv(x86::r9d);
      a.mov(x86::rdx, x86::rax);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::r8, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x78));
      call_plain(x86::r11);
      a.test(x86::al, x86::al);
      a.je(exc_fail);
      a.jmp(exc_done);
      a.bind(exc_fail);
      fail_with(0xC0000001);  // STATUS_UNSUCCESSFUL
      a.bind(exc_done);
    }

    // ---------------- TLS: loader-owned (M9.6) with manual fallback -------
    set_stage(k_stage_tls);
    {
      auto tls_done = a.new_label();
      auto tls_fail = a.new_label();
      auto manual_tls = a.new_label();
      auto loader_fail = a.new_label();
      // Manual-path locals start clean: block == 0 means the post-DllMain
      // cleanup block skips (loader-owned path never allocates a block).
      a.mov(x86::qword_ptr(x86::rbp, -0x90), asmjit::Imm(0));  // block
      a.mov(x86::qword_ptr(x86::rbp, -0x70), asmjit::Imm(0));  // idx
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.cmp(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kReqTlsRva)), asmjit::Imm(0));
      a.je(tls_done);

      // Fabricated LDR entry + gated LdrpHandleTlsData.
      a.mov(x86::r13, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqLoaderEntry)));
      a.test(x86::r13, x86::r13);
      a.je(manual_tls);
      a.mov(x86::r14, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqLoaderGate)));
      a.test(x86::r14, x86::r14);
      a.je(manual_tls);
      a.mov(x86::r15, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqLoaderStateSlot)));
      a.test(x86::r15, x86::r15);
      a.je(manual_tls);
      a.mov(x86::rbx, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqLoaderNtdllBase)));
      a.test(x86::rbx, x86::rbx);
      a.je(manual_tls);
      // In-target gate: the handler pointer must lie inside the target ntdll
      // image and its first 8 bytes must match the host-verified prologue.
      a.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqLoaderNtdllSize)));
      a.cmp(x86::r14, x86::rbx);
      a.jb(manual_tls);
      a.add(x86::rdx, x86::rbx);
      a.cmp(x86::r14, x86::rdx);
      a.jae(manual_tls);
      a.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqLoaderPrologue)));
      a.mov(x86::rcx, x86::ptr(x86::r14));
      a.cmp(x86::rcx, x86::rdx);
      a.jne(manual_tls);

      // Link the fabricated entry into all three PEB->Ldr lists. The list
      // head points at the link field inside the entry, so each list uses its
      // own entry-relative link offset. Entry link address is entry+link_off.
      detail::load_teb_self<Traits>(cc);
      a.mov(x86::rax, x86::ptr(x86::rax, static_cast<std::int32_t>(Traits::teb_offset)));  // PEB
      a.mov(x86::rbx, x86::ptr(x86::rax, static_cast<std::int32_t>(Traits::peb_ldr_offset)));
      a.test(x86::rbx, x86::rbx);
      a.je(manual_tls);
      a.mov(x86::qword_ptr(x86::rbp, -0x1F8), x86::r15);  // state slot
      a.mov(x86::qword_ptr(x86::rbp, -0x200), x86::rbx);  // Ldr
      auto emit_link = [&](std::uint32_t head_off, std::uint32_t link_off) {
        a.mov(x86::rbx, x86::qword_ptr(x86::rbp, -0x200));
        a.lea(x86::rcx, x86::ptr(x86::rbx, static_cast<std::int32_t>(head_off)));    // head
        a.mov(x86::rdx, x86::ptr(x86::rcx));                                        // first
        a.lea(x86::rax, x86::ptr(x86::r13, static_cast<std::int32_t>(link_off)));    // our link
        a.mov(x86::ptr(x86::rax), x86::rdx);
        a.mov(x86::ptr(x86::rax, 8), x86::rcx);
        a.mov(x86::ptr(x86::rdx, 8), x86::rax);
        a.mov(x86::ptr(x86::rcx), x86::rax);
      };
      auto emit_unlink = [&](std::uint32_t link_off) {
        a.lea(x86::rax, x86::ptr(x86::r13, static_cast<std::int32_t>(link_off)));
        a.mov(x86::rcx, x86::ptr(x86::rax, 8));  // prev
        a.mov(x86::rdx, x86::ptr(x86::rax));     // next
        a.mov(x86::ptr(x86::rcx), x86::rdx);
        a.mov(x86::ptr(x86::rdx, 8), x86::rcx);
      };
      emit_link(Traits::ldr_in_load_order_offset, Traits::ldr_entry_in_load_order_link);
      emit_link(Traits::ldr_in_memory_order_offset, Traits::ldr_entry_in_memory_order_link);
      emit_link(Traits::ldr_in_init_order_offset, Traits::ldr_entry_in_init_order_link);

      // Exact-build LdrpHandleTlsData(entry): Win64 rcx = entry, plain ret.
      a.mov(x86::rcx, x86::r13);
      call_plain(x86::r14);
      a.test(x86::eax, x86::eax);
      a.js(loader_fail);
      // The handler returns 0 both on success and on its early-exit paths
      // (loader not initialized / no TLS dir / LoadReason == 9). Only the
      // success epilogue stamps TlsIndex = 0xFFFF on the entry, so that is
      // the signal that loader-owned TLS is really installed.
      a.movzx(x86::eax, x86::word_ptr(x86::r13, static_cast<std::int32_t>(Traits::ldr_entry_tls_index)));
      a.cmp(x86::eax, asmjit::Imm(0xFFFF));
      a.jne(loader_fail);
      // Unlink the fabricated entry from the three PEB->Ldr lists immediately.
      // The loader's LDRP_TLS_ENTRY (created by the handler, kept in
      // LdrpTlsList) retains a pointer to this entry and to the image TLS
      // directory, so the entry/image must outlive the process. Keeping the
      // fabricated entry in the public loader lists would expose it to real
      // loader traversals (LoadLibrary, dependency walks) that expect far more
      // initialized fields; removing it keeps those paths safe.
      emit_unlink(Traits::ldr_entry_in_load_order_link);
      emit_unlink(Traits::ldr_entry_in_memory_order_link);
      emit_unlink(Traits::ldr_entry_in_init_order_link);
      a.mov(x86::r15, x86::qword_ptr(x86::rbp, -0x1F8));
      a.mov(x86::qword_ptr(x86::r15), asmjit::Imm(1));  // loader-owned adopted

      // The loader installs the TLS block but does not run callbacks; run them
      // explicitly (base, DLL_PROCESS_ATTACH, nullptr). No manual cleanup.
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::rbx, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kReqTlsRva)));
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
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::rcx, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::edx, asmjit::Imm(1));
      a.xor_(x86::r8d, x86::r8d);
      call_plain(x86::r11);
      a.add(x86::r13, 8);
      a.jmp(ld_cb_loop);
      a.bind(ld_cb_done);
      a.jmp(tls_done);

      a.bind(loader_fail);
      // Handler rejected the entry (it cleans its own TLS node on failure);
      // undo our three LDR links, then fall back to manual TLS.
      emit_unlink(Traits::ldr_entry_in_load_order_link);
      emit_unlink(Traits::ldr_entry_in_memory_order_link);
      emit_unlink(Traits::ldr_entry_in_init_order_link);

      a.bind(manual_tls);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::r13, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kReqTlsRva)));
      a.lea(x86::r13, x86::ptr(x86::r13, x86::rax));
      a.mov(x86::qword_ptr(x86::rbp, -0x88), x86::r13);  // tls dir

      // templ = End(0x08)-Start(0x00); total = templ + SizeOfZeroFill(0x20)
      a.mov(x86::rax, x86::ptr(x86::r13, 8));
      a.sub(x86::rax, x86::ptr(x86::r13, 0));
      a.mov(x86::qword_ptr(x86::rbp, -0x1B0), x86::rax);  // templ size
      a.mov(x86::eax, x86::dword_ptr(x86::r13, 0x20));
      a.add(x86::rax, x86::qword_ptr(x86::rbp, -0x1B0));
      a.mov(x86::qword_ptr(x86::rbp, -0x1B8), x86::rax);  // total
      a.mov(x86::qword_ptr(x86::rbp, -0x90), asmjit::Imm(0));  // block = 0

      auto have_block = a.new_label();
      a.test(x86::rax, x86::rax);
      a.je(have_block);
      // heap = GetProcessHeap(); block = HeapAlloc(heap, 0, total)
      resolve_export(l_kernel_wide, l_getheap_name);
      a.test(x86::rax, x86::rax);
      a.je(tls_fail);
      a.mov(x86::r11, x86::rax);
      call_plain(x86::r11);
      a.mov(x86::qword_ptr(x86::rbp, -0x78), x86::rax);  // heap (api_tmp)
      resolve_export(l_kernel_wide, l_heapalloc_name);
      a.test(x86::rax, x86::rax);
      a.je(tls_fail);
      a.mov(x86::r11, x86::rax);
      a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x78));
      a.xor_(x86::edx, x86::edx);
      a.mov(x86::r8, x86::qword_ptr(x86::rbp, -0x1B8));
      call_plain(x86::r11);
      a.test(x86::rax, x86::rax);
      a.je(tls_fail);
      a.mov(x86::qword_ptr(x86::rbp, -0x90), x86::rax);  // block
      // rep movsb: rcx=templ, rsi=StartAddressOfRawData, rdi=block.
      // rsi/rdi are saved by our prologue; req is in [rbp-0x08] (safe).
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
      detail::load_teb_self<Traits>(cc);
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
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x70));
      a.inc(x86::rax);
      a.mov(x86::qword_ptr(x86::rbp, -0x70), x86::rax);
      a.jmp(slot_loop);
      a.bind(slot_found);
      // *AddressOfIndex = idx ; TlsSlots[idx] = block
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x88));
      a.mov(x86::rdx, x86::ptr(x86::rax, 16));  // AddressOfIndex
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x70));
      a.mov(x86::ptr(x86::rdx, 0), x86::rax);
      detail::load_teb_self<Traits>(cc);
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
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::rcx, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::edx, asmjit::Imm(1));
      a.xor_(x86::r8d, x86::r8d);
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x78));
      call_plain(x86::r11);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x80));
      a.add(x86::rax, asmjit::Imm(static_cast<std::int32_t>(Traits::pointer_size)));
      a.mov(x86::qword_ptr(x86::rbp, -0x80), x86::rax);
      a.jmp(cb_loop);
      a.bind(cb_done);
      a.jmp(tls_done);
      a.bind(slot_fail);
      a.jmp(tls_fail);
      a.bind(tls_fail);
      fail_with(0xC0000184);  // STATUS_DLL_INIT_FAILED
      a.bind(tls_done);
    }

    // ---------------- DllMain ----------------
    set_stage(k_stage_dllmain);
    {
      auto dllmain_done = a.new_label();
      auto dllmain_fail = a.new_label();
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kReqEntry)));
      a.test(x86::eax, x86::eax);
      a.je(dllmain_done);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::r11, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::eax, x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kReqEntry)));
      a.lea(x86::r11, x86::ptr(x86::r11, x86::rax));  // entry
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.mov(x86::rcx, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::edx, asmjit::Imm(1));
      a.mov(x86::r8, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqReserved)));
      call_plain(x86::r11);
      // Write BOOL through the result-slot pointer (host-owned remote slot
      // that outlives the stub page). Storing INTO req+offset would clobber
      // the pointer field and leave the host slot at 0.
      a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x48));  // req
      a.mov(x86::rdx, x86::ptr(x86::rdx, static_cast<std::int32_t>(kReqDllMainResult)));  // slot ptr
      a.test(x86::rdx, x86::rdx);
      auto skip_result = a.new_label();
      a.je(skip_result);
      a.mov(x86::qword_ptr(x86::rdx, 0), x86::rax);
      a.bind(skip_result);
      a.test(x86::eax, x86::eax);
      a.je(dllmain_fail);
      a.jmp(dllmain_done);
      a.bind(dllmain_fail);
      fail_with(static_cast<std::int32_t>(0xC0000184u));  // STATUS_DLL_INIT_FAILED
      a.bind(dllmain_done);
    }

    // ---------------- TLS cleanup (injection-thread scoped) ----------------
    // ManualMap installs the TLS block only for the injection thread. Leaving
    // the slot populated lets the loader free the block at thread exit; the
    // chunk is then freed a second time (observed 0xC0000374 heap fastfail on
    // the injected thread). Clear the slot and free the block ourselves
    // before returning. Limitation (same as legacy Injector): TLS of the
    // mapped image is then only guaranteed during the injection itself.
    {
      auto tls_cleanup_done = a.new_label();
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
      a.cmp(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kReqTlsRva)), asmjit::Imm(0));
      a.je(tls_cleanup_done);
      a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x90));  // block
      a.test(x86::rax, x86::rax);
      a.je(tls_cleanup_done);
      // array[idx] = 0
      detail::load_teb_self<Traits>(cc);
      a.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(Traits::teb_tls_pointer_offset)));
      a.mov(x86::rcx, x86::qword_ptr(x86::rbp, -0x70));  // idx
      a.mov(x86::qword_ptr(x86::rdx, x86::rcx, 3), asmjit::Imm(0));
      // HeapFree(GetProcessHeap(), 0, block). resolve_export (two nested
      // calls) clobbers every volatile register incl. r11, so park HeapFree
      // in the api_tmp local [rbp-0x78] across the GetProcessHeap resolve;
      // a register park here was the silent-AV bug. Slot is already cleared,
      // so a resolve failure just leaks the block instead of corrupting.
      resolve_export(l_kernel_wide, l_heapfree_name);
      a.test(x86::rax, x86::rax);
      a.je(tls_cleanup_done);
      a.mov(x86::qword_ptr(x86::rbp, -0x78), x86::rax);  // HeapFree ptr
      resolve_export(l_kernel_wide, l_getheap_name);
      a.test(x86::rax, x86::rax);
      a.je(tls_cleanup_done);
      call_plain(x86::rax);               // rax = GetProcessHeap()
      a.mov(x86::rcx, x86::rax);          // heap
      a.xor_(x86::edx, x86::edx);         // flags
      a.mov(x86::r8, x86::qword_ptr(x86::rbp, -0x90));  // block
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x78));
      call_plain(x86::r11);               // HeapFree(heap, 0, block)
      a.mov(x86::qword_ptr(x86::rbp, -0x90), asmjit::Imm(0));  // block = 0
      a.bind(tls_cleanup_done);
    }

    // ---------------- Success ----------------
    set_stage(k_stage_done);
    a.mov(x86::rax, x86::qword_ptr(x86::rbp, -0x48));
    a.mov(x86::rax, x86::ptr(x86::rax, static_cast<std::int32_t>(kReqImageBase)));

    a.bind(epilogue);
    // Release the loader lock on every return path; r12 (callee-saved by
    // Win64 API calls) preserves the return value across the unlock call.
    a.mov(x86::r12, x86::rax);
    {
      auto skip_unlock = a.new_label();
      a.cmp(x86::dword_ptr(x86::rbp, -0x1C8), asmjit::Imm(0));
      a.je(skip_unlock);
      a.xor_(x86::ecx, x86::ecx);                            // Flags = 0
      a.mov(x86::rdx, x86::qword_ptr(x86::rbp, -0x1C0));    // Cookie
      a.mov(x86::r11, x86::qword_ptr(x86::rbp, -0x1D0));    // LdrUnlockLoaderLock
      call_plain(x86::r11);
      a.bind(skip_unlock);
    }
    a.mov(x86::rax, x86::r12);
    // rbp points at the SAVED rbp slot ([rbp] = caller's rbp, [rbp+8] = ret).
    // Pops must start BELOW rbp: lea rsp,[rbp-0x38] (7 pushed regs), pop in
    // reverse push order, then pop rbp and ret. `mov rsp,rbp` + pops shifts
    // every value by one slot (ret reads unwritten stack -> RIP=0).
    a.mov(x86::rsp, x86::rbp);
    a.sub(x86::rsp, asmjit::Imm(0x38));
    a.pop(x86::r15);
    a.pop(x86::r14);
    a.pop(x86::r13);
    a.pop(x86::r12);
    a.pop(x86::rdi);
    a.pop(x86::rsi);
    a.pop(x86::rbx);
    a.pop(x86::rbp);
    a.ret();
    return label;
  }

  // =======================================================================
  // x86 body. Frame: push ebp; mov ebp,esp; push ebx,esi,edi; sub esp,0x180.
  // Locals (ebp-relative, [ebp-0x08]=req):
  //   desc -0x0C  ilt -0x10  iat -0x14  dll_base -0x18  idx -0x1C
  //   api_tmp -0x20  cb_cursor -0x24  tls_dir -0x28  block -0x2C
  //   wide buf -0xE0..-0xE0+0x80 -> use [ebp-0xA0..] computed below; simplest:
  //   wide at ebp-0xF0 (62 wchars = 124 bytes -> ebp-0xF0..ebp-0x74),
  //   namelen ebp-0x70, templsz ebp-0x6C, total ebp-0x68.
  // stdcall args pushed right-to-left; callees clean.
  // =======================================================================
  static auto emit_x86(Compiler<Traits>& cc, asmjit::Label l_ntdll_wide, asmjit::Label l_kernel_wide,
                       asmjit::Label l_getheap_name, asmjit::Label l_heapalloc_name,
                       asmjit::Label l_heapfree_name, asmjit::Label l_ldrlock_name,
                       asmjit::Label l_ldrunlock_name) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;

    auto find_module = *cc.get_symbol(FindModuleByNameModule<Traits>::symbol);
    auto find_export = *cc.get_symbol(FindExportModule<Traits>::symbol);
    auto get_proc = *cc.get_symbol(GetProcAddressModule<Traits>::symbol);
    auto load_library = *cc.get_symbol(LoadLibraryModule<Traits>::symbol);

    const auto label = a.new_label();
    a.bind(label);

    a.push(x86::ebp);
    a.mov(x86::ebp, x86::esp);
    a.push(x86::ebx);
    a.push(x86::esi);
    a.push(x86::edi);
    a.sub(x86::esp, asmjit::Imm(0x180));
    a.mov(x86::eax, x86::dword_ptr(x86::ebp, 8));  // argument (&request)
    a.mov(x86::dword_ptr(x86::ebp, -0x14), x86::eax);

    auto epilogue = a.new_label();
    auto fail_with = [&](std::int32_t ntstatus) {
      auto skip1 = a.new_label();
      auto skip2 = a.new_label();
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqContext)));
      a.test(x86::eax, x86::eax);
      a.je(skip1);
      a.mov(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kCtxNtStatus)), asmjit::Imm(ntstatus));
      a.bind(skip1);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqStatusSlot)));
      a.test(x86::eax, x86::eax);
      a.je(skip2);
      a.mov(x86::dword_ptr(x86::eax, 0), asmjit::Imm(ntstatus));
      a.bind(skip2);
      a.xor_(x86::eax, x86::eax);
      a.jmp(epilogue);
    };
    auto set_stage = [&](std::uint32_t stage) {
      auto skip = a.new_label();
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqContext)));
      a.test(x86::eax, x86::eax);
      a.je(skip);
      a.mov(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kCtxStage)),
            asmjit::Imm(static_cast<std::int32_t>(stage)));
      a.bind(skip);
    };
    auto call1 = [&](asmjit::x86::Gp target, asmjit::x86::Gp arg1) {
      a.push(arg1);
      a.call(target);
    };
    auto call2 = [&](asmjit::x86::Gp target, asmjit::x86::Gp arg1, asmjit::x86::Gp arg2) {
      a.push(arg2);
      a.push(arg1);
      a.call(target);
    };
    auto call3 = [&](asmjit::x86::Gp target, asmjit::x86::Gp arg1, asmjit::x86::Gp arg2,
                     asmjit::x86::Gp arg3) {
      a.push(arg3);
      a.push(arg2);
      a.push(arg1);
      a.call(target);
    };
    auto call_sib1 = [&](asmjit::Label target, asmjit::x86::Gp arg1) {
      a.push(arg1);
      a.call(target);
    };
    auto call_sib2 = [&](asmjit::Label target, asmjit::x86::Gp arg1, asmjit::x86::Gp arg2) {
      a.push(arg2);
      a.push(arg1);
      a.call(target);
    };
    auto resolve_export = [&](asmjit::Label wide_label, asmjit::Label name_label) {
      a.lea(x86::eax, x86::ptr(wide_label));
      a.push(x86::eax);
      a.call(find_module);
      a.lea(x86::ecx, x86::ptr(name_label));
      a.push(x86::ecx);
      a.push(x86::eax);
      // get_proc, not find_export: kernel32 HeapAlloc/HeapFree are forwarded
      // (x86 kernel32 HeapAlloc -> NTDLL.RtlAllocateHeap); find_export would
      // return the tagged forwarder string and `call` would jump into it.
      a.call(get_proc);
    };

    // ---------------- Loader lock (M9) ----------------
    // Locals: cookie ebp-0x100, held ebp-0x104, unlock_fn ebp-0x108,
    //         lock_fn ebp-0x10C, disposition ebp-0x110, ret_save ebp-0x114.
    a.mov(x86::dword_ptr(x86::ebp, -0x104), asmjit::Imm(0));
    set_stage(k_stage_loader_lock);
    {
      auto lock_done = a.new_label();
      auto lock_fail = a.new_label();
      // M10: RunUnderLdrLock gate (see x64 comment); held stays 0 when clear.
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.test(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqOptions)),
             asmjit::Imm(static_cast<std::int32_t>(kOptRunUnderLdrLock)));
      a.je(lock_done);
      resolve_export(l_ntdll_wide, l_ldrlock_name);
      a.test(x86::eax, x86::eax);
      a.je(lock_fail);
      a.mov(x86::dword_ptr(x86::ebp, -0x10C), x86::eax);
      resolve_export(l_ntdll_wide, l_ldrunlock_name);
      a.test(x86::eax, x86::eax);
      a.je(lock_fail);
      a.mov(x86::dword_ptr(x86::ebp, -0x108), x86::eax);
      a.mov(x86::dword_ptr(x86::ebp, -0x110), asmjit::Imm(0));
      // LdrLockLoaderLock(Flags=0, &Disposition, &Cookie): stdcall ret 0xC.
      a.lea(x86::eax, x86::ptr(x86::ebp, -0x110));  // arg2 Disposition*
      a.lea(x86::ecx, x86::ptr(x86::ebp, -0x100));  // arg3 Cookie*
      a.mov(x86::edx, asmjit::Imm(0));               // arg1 Flags
      a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x10C));
      call3(x86::esi, x86::edx, x86::eax, x86::ecx);
      a.test(x86::eax, x86::eax);
      a.js(lock_fail);
      a.mov(x86::dword_ptr(x86::ebp, -0x104), asmjit::Imm(1));
      a.jmp(lock_done);
      a.bind(lock_fail);
      fail_with(static_cast<std::int32_t>(0xC0000001u));
      a.bind(lock_done);
    }

    // ---------------- Imports walk (shared) ----------------
    auto emit_walk = [&](const Walk& w, std::uint32_t req_rva_off) {
      auto walk_done = a.new_label();
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.cmp(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(req_rva_off)), asmjit::Imm(0));
      a.je(walk_done);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::ebx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqImageBase)));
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
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::edi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqImageBase)));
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
      call_sib1(find_module, x86::eax);
      a.test(x86::eax, x86::eax);
      a.jne(have_mod);
      a.lea(x86::eax, x86::ptr(x86::ebp, -0xF0));
      call_sib1(load_library, x86::eax);
      a.test(x86::eax, x86::eax);
      a.je(mod_failed);
      a.bind(have_mod);
      a.mov(x86::dword_ptr(x86::ebp, -0x24), x86::eax);  // dll_base

      // ILT (ebp-0x1C) / IAT (ebp-0x20)
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::esi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqImageBase)));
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
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::edi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqImageBase)));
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
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::edx, x86::dword_ptr(x86::edx, static_cast<std::int32_t>(kReqImageBase)));
      a.lea(x86::edx, x86::ptr(x86::edx, x86::eax));
      a.lea(x86::edx, x86::ptr(x86::edx, 2));
      a.mov(x86::dword_ptr(x86::ebp, -0x2C), x86::edx);  // name ptr (api_tmp)
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x24));
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x2C));
      call_sib2(get_proc, x86::eax, x86::edx);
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
      a.lea(x86::edx, x86::ptr(x86::ecx, x86::eax));  // NT headers
      a.lea(x86::edx, x86::ptr(x86::edx, 24 + 96));   // PE32 export entry
      a.mov(x86::eax, x86::dword_ptr(x86::edx, 0));   // export RVA
      a.mov(x86::dword_ptr(x86::ebp, -0x40), x86::eax);  // exp_rva
      a.mov(x86::eax, x86::dword_ptr(x86::edx, 4));   // export size
      a.mov(x86::dword_ptr(x86::ebp, -0x44), x86::eax);  // exp_size
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x40));
      a.lea(x86::edx, x86::ptr(x86::ecx, x86::eax));  // export dir
      a.mov(x86::eax, x86::dword_ptr(x86::edx, 16));  // Base
      a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x24));  // dll base (keep)
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x2C));  // ordinal
      a.sub(x86::ecx, x86::eax);  // index
      a.mov(x86::eax, x86::dword_ptr(x86::edx, 28));  // funcs RVA
      a.lea(x86::edx, x86::ptr(x86::esi, x86::eax));  // funcs[]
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
      // -> GetProcAddress. Scratch: wide buf [ebp-0xF0], fwd ptr -> [ebp-0x60].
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
      call_sib1(find_module, x86::eax);
      a.test(x86::eax, x86::eax);
      a.je(proc_fail);
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x2C));
      call_sib2(get_proc, x86::eax, x86::edx);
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
      fail_with(0xC0000034);
      a.bind(mod_failed);
      fail_with(0xC0000034);

      a.bind(fn_done);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x18));
      a.add(x86::eax, asmjit::Imm(static_cast<std::int32_t>(w.stride)));
      a.mov(x86::dword_ptr(x86::ebp, -0x18), x86::eax);
      a.jmp(desc_loop);

      a.bind(desc_done);
      a.jmp(walk_done);
      a.bind(walk_done);
    };

    set_stage(k_stage_imports);
    emit_walk(Walk{20, 12, 0, 16, true}, kReqImportRva);
    emit_walk(Walk{32, 4, 16, 12, false}, kReqDelayRva);

    // ---------------- Exception (x86): no-op ----------------
    set_stage(k_stage_exception);
    {
      // No RUNTIME_FUNCTION table and no AddFunctionTable on x86 SEH in this
      // design revision; stage recorded for symmetry, nothing to call.
    }

    // ---------------- TLS: loader-owned (M9.6) with manual fallback -------
    set_stage(k_stage_tls);
    {
      auto tls_done = a.new_label();
      auto tls_fail = a.new_label();
      auto manual_tls = a.new_label();
      auto loader_fail = a.new_label();
      // Manual-path block/idx start clean (loader path leaves them 0 so the
      // post-DllMain cleanup never touches a loader-owned TLS node).
      a.mov(x86::dword_ptr(x86::ebp, -0x38), asmjit::Imm(0));  // block
      a.mov(x86::dword_ptr(x86::ebp, -0x28), asmjit::Imm(0));  // idx
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.cmp(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqTlsRva)), asmjit::Imm(0));
      a.je(tls_done);

      // Loader-owned TLS attempt. Scratch: entry -0x120, gate -0x124,
      // state -0x128, ldr -0x12C, link -0x130, prev -0x134, next -0x138.
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::edi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqLoaderEntry)));
      a.test(x86::edi, x86::edi);
      a.je(manual_tls);
      a.mov(x86::dword_ptr(x86::ebp, -0x120), x86::edi);  // entry
      a.mov(x86::esi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqLoaderGate)));
      a.test(x86::esi, x86::esi);
      a.je(manual_tls);
      a.mov(x86::dword_ptr(x86::ebp, -0x124), x86::esi);  // gate
      a.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqLoaderStateSlot)));
      a.test(x86::edx, x86::edx);
      a.je(manual_tls);
      a.mov(x86::dword_ptr(x86::ebp, -0x128), x86::edx);  // state slot
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqLoaderNtdllBase)));
      a.test(x86::ecx, x86::ecx);
      a.je(manual_tls);
      // In-target gate: handler inside ntdll range and prologue bytes match.
      a.mov(x86::ebx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqLoaderNtdllSize)));
      a.cmp(x86::esi, x86::ecx);
      a.jb(manual_tls);
      a.add(x86::ebx, x86::ecx);
      a.cmp(x86::esi, x86::ebx);
      a.jae(manual_tls);
      // x86 handler starts with push-imm32 whose immediate is relocated in
      // memory, so validate the stable first 4 bytes (push 0x70/0x68/0x20)
      // only; x64 validates all 8.
      a.mov(x86::ebx, x86::dword_ptr(x86::esi));  // first 4 bytes of handler
      a.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqLoaderPrologue)));
      a.cmp(x86::ebx, x86::edx);
      a.jne(manual_tls);

      // Link the fabricated entry into the three PEB->Ldr lists.
      detail::load_teb_self<Traits>(cc);
      a.mov(x86::eax, x86::ptr(x86::eax, static_cast<std::int32_t>(Traits::teb_offset)));  // PEB
      a.mov(x86::eax, x86::ptr(x86::eax, static_cast<std::int32_t>(Traits::peb_ldr_offset)));
      a.test(x86::eax, x86::eax);
      a.je(manual_tls);
      a.mov(x86::dword_ptr(x86::ebp, -0x12C), x86::eax);  // Ldr
      auto emit_link = [&](std::uint32_t head_off, std::uint32_t link_off) {
        a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x12C));
        a.lea(x86::eax, x86::ptr(x86::eax, static_cast<std::int32_t>(head_off)));    // head
        a.mov(x86::dword_ptr(x86::ebp, -0x130), x86::eax);                          // head copy
        a.mov(x86::edx, x86::dword_ptr(x86::eax));                                  // first
        a.mov(x86::edi, x86::dword_ptr(x86::ebp, -0x120));                          // entry
        a.lea(x86::eax, x86::ptr(x86::edi, static_cast<std::int32_t>(link_off)));    // our link
        a.mov(x86::dword_ptr(x86::eax), x86::edx);
        a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x130));
        a.mov(x86::dword_ptr(x86::eax, 4), x86::ecx);
        a.mov(x86::dword_ptr(x86::edx, 4), x86::eax);
        a.mov(x86::dword_ptr(x86::ecx), x86::eax);
      };
      auto emit_unlink = [&](std::uint32_t link_off) {
        a.mov(x86::edi, x86::dword_ptr(x86::ebp, -0x120));
        a.lea(x86::eax, x86::ptr(x86::edi, static_cast<std::int32_t>(link_off)));
        a.mov(x86::ecx, x86::dword_ptr(x86::eax, 4));  // prev
        a.mov(x86::edx, x86::dword_ptr(x86::eax));     // next
        a.mov(x86::dword_ptr(x86::ecx), x86::edx);
        a.mov(x86::dword_ptr(x86::edx, 4), x86::ecx);
      };
      emit_link(Traits::ldr_in_load_order_offset, Traits::ldr_entry_in_load_order_link);
      emit_link(Traits::ldr_in_memory_order_offset, Traits::ldr_entry_in_memory_order_link);
      emit_link(Traits::ldr_in_init_order_offset, Traits::ldr_entry_in_init_order_link);

      // fastcall LdrpHandleTlsData(entry): ecx = entry, plain ret.
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x120));
      a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x124));
      a.call(x86::esi);
      a.test(x86::eax, x86::eax);
      a.js(loader_fail);
      // Success epilogue stamps TlsIndex = 0xFFFF; early-exit paths leave it
      // untouched and also return 0, so verify the stamp before adopting.
      a.mov(x86::edi, x86::dword_ptr(x86::ebp, -0x120));
      a.movzx(x86::eax, x86::word_ptr(x86::edi, static_cast<std::int32_t>(Traits::ldr_entry_tls_index)));
      a.cmp(x86::eax, asmjit::Imm(0xFFFF));
      a.jne(loader_fail);
      // Unlink from the three PEB->Ldr lists right away (see x64 comment): the
      // loader's LdrpTlsList node keeps pointing at this entry, but real
      // loader traversals must never see the partially initialized entry.
      emit_unlink(Traits::ldr_entry_in_load_order_link);
      emit_unlink(Traits::ldr_entry_in_memory_order_link);
      emit_unlink(Traits::ldr_entry_in_init_order_link);
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x128));
      a.mov(x86::dword_ptr(x86::edx), asmjit::Imm(1));  // loader-owned adopted

      // Run TLS callbacks explicitly (base, DLL_PROCESS_ATTACH, nullptr).
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::edi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqTlsRva)));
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
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqImageBase)));  // base
      a.mov(x86::edi, asmjit::Imm(1));  // reason
      a.xor_(x86::edx, x86::edx);       // reserved
      call3(x86::esi, x86::ecx, x86::edi, x86::edx);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x30));
      a.add(x86::eax, asmjit::Imm(4));
      a.mov(x86::dword_ptr(x86::ebp, -0x30), x86::eax);
      a.jmp(ld_cb_loop);
      a.bind(ld_cb_done);
      a.jmp(tls_done);

      a.bind(loader_fail);
      emit_unlink(Traits::ldr_entry_in_load_order_link);
      emit_unlink(Traits::ldr_entry_in_memory_order_link);
      emit_unlink(Traits::ldr_entry_in_init_order_link);

      a.bind(manual_tls);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::edi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqTlsRva)));
      a.lea(x86::edi, x86::ptr(x86::edi, x86::eax));
      a.mov(x86::dword_ptr(x86::ebp, -0x34), x86::edi);  // tls dir

      // templ = End(0x04)-Start(0x00); total = templ + SizeOfZeroFill(0x10)
      a.mov(x86::eax, x86::dword_ptr(x86::edi, 4));
      a.sub(x86::eax, x86::dword_ptr(x86::edi, 0));
      a.mov(x86::dword_ptr(x86::ebp, -0x6C), x86::eax);  // templ
      a.mov(x86::eax, x86::dword_ptr(x86::edi, 0x10));
      a.add(x86::eax, x86::dword_ptr(x86::ebp, -0x6C));
      a.mov(x86::dword_ptr(x86::ebp, -0x68), x86::eax);  // total
      a.mov(x86::dword_ptr(x86::ebp, -0x38), asmjit::Imm(0));  // block

      auto have_block = a.new_label();
      a.test(x86::eax, x86::eax);
      a.je(have_block);
      // heap = GetProcessHeap(); block = HeapAlloc(heap, 0, total)
      resolve_export(l_kernel_wide, l_getheap_name);
      a.test(x86::eax, x86::eax);
      a.je(tls_fail);
      a.mov(x86::esi, x86::eax);
      a.call(x86::esi);  // 0 args
      a.mov(x86::dword_ptr(x86::ebp, -0x2C), x86::eax);  // heap
      resolve_export(l_kernel_wide, l_heapalloc_name);
      a.test(x86::eax, x86::eax);
      a.je(tls_fail);
      a.mov(x86::esi, x86::eax);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x2C));  // heap
      a.mov(x86::ecx, asmjit::Imm(0));                   // flags
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x68));  // total
      call3(x86::esi, x86::eax, x86::ecx, x86::edx);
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
      // dereference it before indexing (verified live on x64).
      detail::load_teb_self<Traits>(cc);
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
      detail::load_teb_self<Traits>(cc);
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
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqImageBase)));  // base
      a.mov(x86::edx, asmjit::Imm(0));  // reserved
      a.mov(x86::edi, asmjit::Imm(1));  // reason
      call3(x86::esi, x86::ecx, x86::edi, x86::edx);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x30));
      a.add(x86::eax, asmjit::Imm(4));
      a.mov(x86::dword_ptr(x86::ebp, -0x30), x86::eax);
      a.jmp(cb_loop);
      a.bind(cb_done);
      a.jmp(tls_done);
      a.bind(slot_fail);
      a.jmp(tls_fail);
      a.bind(tls_fail);
      fail_with(0xC0000184);
      a.bind(tls_done);
    }

    // ---------------- DllMain ----------------
    set_stage(k_stage_dllmain);
    {
      auto dllmain_done = a.new_label();
      auto dllmain_fail = a.new_label();
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqEntry)));
      a.test(x86::eax, x86::eax);
      a.je(dllmain_done);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::esi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqEntry)));
      a.lea(x86::esi, x86::ptr(x86::esi, x86::eax));  // entry
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqImageBase)));
      a.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqReserved)));
      a.mov(x86::edi, asmjit::Imm(1));
      call3(x86::esi, x86::ecx, x86::edi, x86::edx);
      // Write BOOL through the result-slot pointer (see x64 note).
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x14));  // req
      a.mov(x86::ecx, x86::dword_ptr(x86::ecx, static_cast<std::int32_t>(kReqDllMainResult)));  // slot ptr
      a.test(x86::ecx, x86::ecx);
      auto skip_result = a.new_label();
      a.je(skip_result);
      a.mov(x86::dword_ptr(x86::ecx, 0), x86::eax);
      a.bind(skip_result);
      a.test(x86::eax, x86::eax);
      a.je(dllmain_fail);
      a.jmp(dllmain_done);
      a.bind(dllmain_fail);
      fail_with(static_cast<std::int32_t>(0xC0000184u));
      a.bind(dllmain_done);
    }

    // ---------------- TLS cleanup (injection-thread scoped; see x64) -------
    // Locals: idx [ebp-0x28], block [ebp-0x38], heap/api_tmp [ebp-0x2C].
    {
      auto tls_cleanup_done = a.new_label();
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
      a.cmp(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqTlsRva)), asmjit::Imm(0));
      a.je(tls_cleanup_done);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x38));  // block
      a.test(x86::eax, x86::eax);
      a.je(tls_cleanup_done);
      // array[idx] = 0
      detail::load_teb_self<Traits>(cc);
      a.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Traits::teb_tls_pointer_offset)));
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x28));  // idx
      a.mov(x86::dword_ptr(x86::edx, x86::ecx, 2), asmjit::Imm(0));
      // HeapFree(GetProcessHeap(), 0, block): park HeapFree in [ebp-0x30]
      // (cb_cursor, dead now) across the GetProcessHeap resolve.
      resolve_export(l_kernel_wide, l_heapfree_name);
      a.test(x86::eax, x86::eax);
      a.je(tls_cleanup_done);
      a.mov(x86::dword_ptr(x86::ebp, -0x30), x86::eax);  // HeapFree ptr
      resolve_export(l_kernel_wide, l_getheap_name);
      a.test(x86::eax, x86::eax);
      a.je(tls_cleanup_done);
      a.call(x86::eax);                     // eax = GetProcessHeap()
      a.mov(x86::eax, x86::eax);            // (arg1 = heap, kept in eax below)
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x38));  // block -> arg3 tmp
      a.mov(x86::ecx, asmjit::Imm(0));      // flags -> arg2 tmp
      a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x30));  // HeapFree fn
      call3(x86::esi, x86::eax, x86::ecx, x86::edx);
      a.mov(x86::dword_ptr(x86::ebp, -0x38), asmjit::Imm(0));  // block = 0
      a.bind(tls_cleanup_done);
    }

    // ---------------- Success ----------------
    set_stage(k_stage_done);
    a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x14));
    a.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kReqImageBase)));

    a.bind(epilogue);
    // Release the loader lock on every return path (stdcall ret 8).
    a.mov(x86::dword_ptr(x86::ebp, -0x114), x86::eax);
    {
      auto skip_unlock = a.new_label();
      a.cmp(x86::dword_ptr(x86::ebp, -0x104), asmjit::Imm(0));
      a.je(skip_unlock);
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x100));   // arg2 Cookie
      a.mov(x86::ecx, asmjit::Imm(0));                     // arg1 Flags
      a.mov(x86::esi, x86::dword_ptr(x86::ebp, -0x108));   // LdrUnlockLoaderLock
      call2(x86::esi, x86::ecx, x86::edx);
      a.bind(skip_unlock);
    }
    a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x114));
    a.add(x86::esp, asmjit::Imm(0x180));
    a.pop(x86::edi);
    a.pop(x86::esi);
    a.pop(x86::ebx);
    a.pop(x86::ebp);
    a.ret(asmjit::Imm(4));
    return label;
  }
};

}  // namespace vein::codegen
