#pragma once

// Shared emit helpers for the per-stage ManualMap modules (mm_module/*.hpp).
//
// Every stage is compiled as its own standalone function with the SAME
// contract as the composed ManualMap entry:
//
//   x64: Win64, rcx = &ManualMapRequest, returns image_base or 0
//   x86: stdcall, [ebp+8] = &ManualMapRequest, ret 4, returns image_base or 0
//
// The frame keeps the historical ManualMap layout (req at x64 rbp-0x48 /
// x86 ebp-0x14, wide buffer at x64 rbp-0x1A0 / x86 ebp-0xF0), so a stage can
// be executed in isolation while the shared request block carries the
// cross-stage state (manual TLS block/index) between them.
//
// Shared request offsets are derived with offsetof() from the real struct so
// the shellcode cannot drift from manual_map_types.hpp.

#include <cstdint>
#include <vector>

#include <asmjit/core.h>
#include <asmjit/x86.h>

#include "vein/codegen/api_modules.hpp"
#include "vein/codegen/compiler.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/codegen/resolver.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen::mm
{

// NUL-terminated ASCII byte copy for embed_data.
inline auto cstr_bytes(const char* text) -> std::vector<char>
{
  std::vector<char> out;
  for (const char* p = text; *p != '\0'; ++p)
    out.push_back(*p);
  out.push_back('\0');
  return out;
}

// RemoteExecutionContext<Traits> offsets (see remote/context.hpp).
inline constexpr std::uint32_t kCtxStage = 0x0C;

inline constexpr auto ctx_nt_status(bool is_x64) noexcept -> std::uint32_t
{
  return is_x64 ? 0x38u : 0x24u;
}

// vein::OptionsType bit mirrored for the in-target RunUnderLdrLock gate.
inline constexpr std::uint32_t kOptRunUnderLdrLock = 1u << 20;

// TLS directory callback-array offset (PE32: +0x0C, PE32+: +0x18).
inline constexpr auto tls_callbacks_offset(bool is_x64) noexcept -> std::uint32_t
{
  return is_x64 ? 0x18u : 0x0Cu;
}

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

// ManualMapRequest<Traits> field offsets (offsetof: never hand-maintained).
template <class Traits>
struct ReqOff
{
  using R = ManualMapRequest<Traits>;
  static constexpr std::uint32_t image_base = static_cast<std::uint32_t>(offsetof(R, image_base));
  static constexpr std::uint32_t delta = static_cast<std::uint32_t>(offsetof(R, delta));
  static constexpr std::uint32_t image_size = static_cast<std::uint32_t>(offsetof(R, image_size));
  static constexpr std::uint32_t reloc_rva = static_cast<std::uint32_t>(offsetof(R, reloc_rva));
  static constexpr std::uint32_t import_rva = static_cast<std::uint32_t>(offsetof(R, import_rva));
  static constexpr std::uint32_t delay_rva = static_cast<std::uint32_t>(offsetof(R, delay_rva));
  static constexpr std::uint32_t exception_rva = static_cast<std::uint32_t>(offsetof(R, exception_rva));
  static constexpr std::uint32_t exception_size = static_cast<std::uint32_t>(offsetof(R, exception_size));
  static constexpr std::uint32_t tls_rva = static_cast<std::uint32_t>(offsetof(R, tls_rva));
  static constexpr std::uint32_t cookie_va = static_cast<std::uint32_t>(offsetof(R, cookie_va));
  static constexpr std::uint32_t entry = static_cast<std::uint32_t>(offsetof(R, entry_rva_or_abs));
  static constexpr std::uint32_t reserved = static_cast<std::uint32_t>(offsetof(R, reserved));
  static constexpr std::uint32_t context = static_cast<std::uint32_t>(offsetof(R, context_ptr));
  static constexpr std::uint32_t dllmain_result = static_cast<std::uint32_t>(offsetof(R, dllmain_result));
  static constexpr std::uint32_t status_slot = static_cast<std::uint32_t>(offsetof(R, status_slot));
  static constexpr std::uint32_t option_bits = static_cast<std::uint32_t>(offsetof(R, option_bits));
  static constexpr std::uint32_t loader_entry = static_cast<std::uint32_t>(offsetof(R, loader_entry));
  static constexpr std::uint32_t loader_aux_base = static_cast<std::uint32_t>(offsetof(R, loader_aux_base));
  static constexpr std::uint32_t loader_aux_size = static_cast<std::uint32_t>(offsetof(R, loader_aux_size));
  static constexpr std::uint32_t loader_gate = static_cast<std::uint32_t>(offsetof(R, loader_tls_gate));
  static constexpr std::uint32_t loader_state_slot = static_cast<std::uint32_t>(offsetof(R, loader_state_slot));
  static constexpr std::uint32_t loader_ntdll_base = static_cast<std::uint32_t>(offsetof(R, loader_ntdll_base));
  static constexpr std::uint32_t loader_ntdll_size = static_cast<std::uint32_t>(offsetof(R, loader_ntdll_size));
  static constexpr std::uint32_t loader_prologue = static_cast<std::uint32_t>(offsetof(R, loader_prologue));
  static constexpr std::uint32_t loader_tls_list = static_cast<std::uint32_t>(offsetof(R, loader_tls_list));
  static constexpr std::uint32_t tls_block = static_cast<std::uint32_t>(offsetof(R, tls_block));
  static constexpr std::uint32_t tls_index = static_cast<std::uint32_t>(offsetof(R, tls_index));
  static constexpr std::uint32_t loader_lock_held = static_cast<std::uint32_t>(offsetof(R, loader_lock_held));
  static constexpr std::uint32_t loader_lock_cookie = static_cast<std::uint32_t>(offsetof(R, loader_lock_cookie));
  static constexpr std::uint32_t loader_unlock_fn = static_cast<std::uint32_t>(offsetof(R, loader_unlock_fn));
  static constexpr std::uint32_t loader_release_gate = static_cast<std::uint32_t>(offsetof(R, loader_release_gate));
  static constexpr std::uint32_t loader_release_prologue =
      static_cast<std::uint32_t>(offsetof(R, loader_release_prologue));
  static constexpr std::uint32_t loader_release_slot = static_cast<std::uint32_t>(offsetof(R, loader_release_slot));
  static constexpr std::uint32_t import_rollback_slot = static_cast<std::uint32_t>(offsetof(R, import_rollback_slot));
};

// rax/eax = TEB base itself (TEB.Self: gs:[0x30] x64 / fs:[0x18] x86).
// ThreadLocalStoragePointer is a pointer to a heap PVOID[64] array; it is
// neither inline in the TEB nor in the PEB -- dereference before indexing.
template <class Traits>
void load_teb_self(Compiler<Traits>& cc)
{
  auto& a = cc.assembler();
  namespace x86 = asmjit::x86;
  constexpr std::uint32_t k_self_offset = Traits::is_x64 ? 0x30 : 0x18;
  auto mem =
      asmjit::x86::Mem(static_cast<std::uint64_t>(k_self_offset), static_cast<std::uint32_t>(Traits::pointer_size));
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

// Per-stage emitter: prologue, stage/failure writeback, sibling/API call
// helpers and epilogue. Frame offsets match the historical monolith so the
// stage bodies are unchanged.
template <class Traits>
class MmEmit
{
 public:
  using Req = ReqOff<Traits>;

  static constexpr std::int32_t kReqSlot = Traits::is_x64 ? -0x48 : -0x14;
  static constexpr std::uint32_t kFrameSize = Traits::is_x64 ? 0x220 : 0x180;

  MmEmit(Compiler<Traits>& cc, asmjit::Label find_module, asmjit::Label get_proc)
      : cc_(cc),
        a_(cc.assembler()),
        find_module_(find_module),
        get_proc_(get_proc)
  {
    epilogue_ = a_.new_label();
    fail_epilogue_ = a_.new_label();
  }

  [[nodiscard]] auto assembler() -> asmjit::x86::Assembler&
  {
    return a_;
  }
  [[nodiscard]] auto epilogue() const -> asmjit::Label
  {
    return epilogue_;
  }
  [[nodiscard]] auto find_module() const -> asmjit::Label
  {
    return find_module_;
  }
  [[nodiscard]] auto get_proc() const -> asmjit::Label
  {
    return get_proc_;
  }

  // Binds the stage entry label and emits the standard prologue; the request
  // argument then lives at [rbp+kReqSlot] ([ebp+kReqSlot] on x86).
  void bind(asmjit::Label label)
  {
    namespace x86 = asmjit::x86;
    a_.bind(label);
    if constexpr (Traits::is_x64)
    {
      a_.push(x86::rbp);
      a_.mov(x86::rbp, x86::rsp);
      a_.push(x86::rbx);
      a_.push(x86::rsi);
      a_.push(x86::rdi);
      a_.push(x86::r12);
      a_.push(x86::r13);
      a_.push(x86::r14);
      a_.push(x86::r15);
      a_.and_(x86::rsp, asmjit::Imm(-16));
      // Frame must extend BELOW the lowest local (wide buffer at rbp-0x1A0).
      a_.sub(x86::rsp, asmjit::Imm(static_cast<std::int32_t>(kFrameSize)));
      a_.mov(x86::qword_ptr(x86::rbp, kReqSlot), x86::rcx);
    }
    else
    {
      a_.push(x86::ebp);
      a_.mov(x86::ebp, x86::esp);
      a_.push(x86::ebx);
      a_.push(x86::esi);
      a_.push(x86::edi);
      a_.sub(x86::esp, asmjit::Imm(static_cast<std::int32_t>(kFrameSize)));
      a_.mov(x86::eax, x86::dword_ptr(x86::ebp, 8));
      a_.mov(x86::dword_ptr(x86::ebp, kReqSlot), x86::eax);
    }
  }

  // Writes the failing NTSTATUS into the execution context and the status
  // slot, returns 0 and jumps to the stage epilogue.
  void fail_with(std::int32_t ntstatus)
  {
    namespace x86 = asmjit::x86;
    auto skip1 = a_.new_label();
    auto skip2 = a_.new_label();
    if constexpr (Traits::is_x64)
    {
      a_.mov(x86::rax, x86::qword_ptr(x86::rbp, kReqSlot));
      a_.mov(x86::rax, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::context)));
      a_.test(x86::rax, x86::rax);
      a_.je(skip1);
      a_.mov(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(ctx_nt_status(true))), asmjit::Imm(ntstatus));
      a_.bind(skip1);
      a_.mov(x86::rax, x86::qword_ptr(x86::rbp, kReqSlot));
      a_.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::status_slot)));
      a_.test(x86::rdx, x86::rdx);
      a_.je(skip2);
      a_.mov(x86::dword_ptr(x86::rdx, 0), asmjit::Imm(ntstatus));
      a_.bind(skip2);
      a_.xor_(x86::eax, x86::eax);
    }
    else
    {
      a_.mov(x86::eax, x86::dword_ptr(x86::ebp, kReqSlot));
      a_.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::context)));
      a_.test(x86::eax, x86::eax);
      a_.je(skip1);
      a_.mov(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(ctx_nt_status(false))), asmjit::Imm(ntstatus));
      a_.bind(skip1);
      a_.mov(x86::eax, x86::dword_ptr(x86::ebp, kReqSlot));
      a_.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::status_slot)));
      a_.test(x86::eax, x86::eax);
      a_.je(skip2);
      a_.mov(x86::dword_ptr(x86::eax, 0), asmjit::Imm(ntstatus));
      a_.bind(skip2);
      a_.xor_(x86::eax, x86::eax);
    }
    a_.jmp(fail_epilogue_);
  }

  // Records the current MapStage in the execution context.
  void set_stage(std::uint32_t stage)
  {
    namespace x86 = asmjit::x86;
    auto skip = a_.new_label();
    if constexpr (Traits::is_x64)
    {
      a_.mov(x86::rax, x86::qword_ptr(x86::rbp, kReqSlot));
      a_.mov(x86::rax, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::context)));
      a_.test(x86::rax, x86::rax);
      a_.je(skip);
      a_.mov(x86::dword_ptr(x86::rax, static_cast<std::int32_t>(kCtxStage)),
             asmjit::Imm(static_cast<std::int32_t>(stage)));
      a_.bind(skip);
    }
    else
    {
      a_.mov(x86::eax, x86::dword_ptr(x86::ebp, kReqSlot));
      a_.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::context)));
      a_.test(x86::eax, x86::eax);
      a_.je(skip);
      a_.mov(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(kCtxStage)),
             asmjit::Imm(static_cast<std::int32_t>(stage)));
      a_.bind(skip);
    }
  }

  // x64: register-indirect call; the frame keeps rsp 16-byte aligned, so only
  // the 32-byte shadow space needs to be reserved.
  void call_plain(asmjit::x86::Gp target)
  {
    static_assert(Traits::is_x64, "call_plain is x64-only; use call1/2/3 on x86");
    namespace x86 = asmjit::x86;
    a_.sub(x86::rsp, asmjit::Imm(32));
    a_.call(target);
    a_.add(x86::rsp, asmjit::Imm(32));
  }

  // x64: call a sibling module label directly (same shadow-space contract).
  void call_plain(asmjit::Label target)
  {
    static_assert(Traits::is_x64, "call_plain is x64-only; use call1/2/3 on x86");
    namespace x86 = asmjit::x86;
    a_.sub(x86::rsp, asmjit::Imm(32));
    a_.call(target);
    a_.add(x86::rsp, asmjit::Imm(32));
  }

  // x86: push args right-to-left then call (stdcall callees clean up).
  void call1(asmjit::x86::Gp target, asmjit::x86::Gp arg1)
  {
    a_.push(arg1);
    a_.call(target);
  }

  void call2(asmjit::x86::Gp target, asmjit::x86::Gp arg1, asmjit::x86::Gp arg2)
  {
    a_.push(arg2);
    a_.push(arg1);
    a_.call(target);
  }

  void call3(asmjit::x86::Gp target, asmjit::x86::Gp arg1, asmjit::x86::Gp arg2, asmjit::x86::Gp arg3)
  {
    a_.push(arg3);
    a_.push(arg2);
    a_.push(arg1);
    a_.call(target);
  }

  void call_sib1(asmjit::Label target, asmjit::x86::Gp arg1)
  {
    a_.push(arg1);
    a_.call(target);
  }

  void call_sib2(asmjit::Label target, asmjit::x86::Gp arg1, asmjit::x86::Gp arg2)
  {
    a_.push(arg2);
    a_.push(arg1);
    a_.call(target);
  }

  // Resolves a kernel32/ntdll export through GetProcAddress (never FindExport:
  // forwarded exports would come back as a tagged string pointer and `call`
  // would jump into 0x8000... space). Result in rax/eax.
  void resolve_export(asmjit::Label wide_label, asmjit::Label name_label)
  {
    namespace x86 = asmjit::x86;
    if constexpr (Traits::is_x64)
    {
      a_.lea(x86::rcx, x86::ptr(wide_label));
      call_plain(find_module_);
      a_.mov(x86::rcx, x86::rax);
      a_.lea(x86::rdx, x86::ptr(name_label));
      call_plain(get_proc_);
    }
    else
    {
      a_.lea(x86::eax, x86::ptr(wide_label));
      a_.push(x86::eax);
      a_.call(find_module_);
      a_.lea(x86::ecx, x86::ptr(name_label));
      a_.push(x86::ecx);
      a_.push(x86::eax);
      a_.call(get_proc_);
    }
  }

  // Returns image_base (success) and falls into the epilogue.
  void return_image_base()
  {
    namespace x86 = asmjit::x86;
    if constexpr (Traits::is_x64)
    {
      a_.mov(x86::rax, x86::qword_ptr(x86::rbp, kReqSlot));
      a_.mov(x86::rax, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::image_base)));
    }
    else
    {
      a_.mov(x86::eax, x86::dword_ptr(x86::ebp, kReqSlot));
      a_.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::image_base)));
    }
  }

  // Releases LdrLockLoaderLock if the loader-lock stage took it. Called from
  // every stage epilogue, so a failure later in the pipeline cannot leak the
  // lock. Preserves the current rax/eax result.
  void release_loader_lock()
  {
    namespace x86 = asmjit::x86;
    auto skip = a_.new_label();
    if constexpr (Traits::is_x64)
    {
      // r12 is callee-saved by Win64 API calls and preserves the result.
      a_.mov(x86::r12, x86::rax);
      a_.mov(x86::rax, x86::qword_ptr(x86::rbp, kReqSlot));
      a_.mov(x86::rax, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_lock_held)));
      a_.test(x86::eax, x86::eax);
      a_.je(skip);
      a_.xor_(x86::ecx, x86::ecx);  // Flags = 0
      a_.mov(x86::rax, x86::qword_ptr(x86::rbp, kReqSlot));
      a_.mov(x86::rdx, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_lock_cookie)));
      a_.mov(x86::r11, x86::ptr(x86::rax, static_cast<std::int32_t>(Req::loader_unlock_fn)));
      call_plain(x86::r11);
      a_.bind(skip);
      // Clear the flag: a released lock must never be released twice.
      a_.mov(x86::rdx, x86::qword_ptr(x86::rbp, kReqSlot));
      a_.mov(x86::qword_ptr(x86::rdx, static_cast<std::int32_t>(Req::loader_lock_held)), asmjit::Imm(0));
      a_.mov(x86::rax, x86::r12);
    }
    else
    {
      // Park the result in a dedicated frame slot (x86 has no spare
      // callee-saved register guaranteed across the stdcall unlock).
      a_.mov(x86::dword_ptr(x86::ebp, -0x114), x86::eax);
      a_.mov(x86::eax, x86::dword_ptr(x86::ebp, kReqSlot));
      a_.mov(x86::eax, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_lock_held)));
      a_.test(x86::eax, x86::eax);
      a_.je(skip);
      a_.mov(x86::eax, x86::dword_ptr(x86::ebp, kReqSlot));
      a_.mov(x86::edx, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_lock_cookie)));
      a_.mov(x86::ecx, asmjit::Imm(0));  // Flags = 0
      a_.mov(x86::esi, x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_unlock_fn)));
      call2(x86::esi, x86::ecx, x86::edx);
      a_.bind(skip);
      // Clear the flag: a released lock must never be released twice.
      a_.mov(x86::eax, x86::dword_ptr(x86::ebp, kReqSlot));
      a_.mov(x86::dword_ptr(x86::eax, static_cast<std::int32_t>(Req::loader_lock_held)), asmjit::Imm(0));
      a_.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x114));
    }
  }

  // Emits the stage epilogue (restores the frame, returns rax/eax).
  //
  // The loader lock is held across stages when composed: the failure path
  // always releases it (a mid-pipeline failure can never leak the lock), but
  // the success path only releases when `release_on_success` is set. That is
  // the final stage (TlsCleanup) of the composed pipeline; a standalone
  // stage leaves the lock state in the request for the caller (or a later
  // stage) to release.
  void end(bool release_on_success = false)
  {
    namespace x86 = asmjit::x86;
    // The body falls through into end(); send it to the restore label first so
    // it never executes the failure epilogue (which would release the lock).
    a_.jmp(epilogue_);
    a_.bind(fail_epilogue_);
    release_loader_lock();
    a_.jmp(epilogue_);
    a_.bind(epilogue_);
    if (release_on_success)
      release_loader_lock();
    if constexpr (Traits::is_x64)
    {
      // rbp points at the SAVED rbp slot ([rbp] = caller rbp, [rbp+8] = ret).
      // Start the pops BELOW rbp: `mov rsp,rbp` would shift every value by one
      // slot and read an unwritten ret address (RIP=0).
      a_.mov(x86::rsp, x86::rbp);
      a_.sub(x86::rsp, asmjit::Imm(0x38));
      a_.pop(x86::r15);
      a_.pop(x86::r14);
      a_.pop(x86::r13);
      a_.pop(x86::r12);
      a_.pop(x86::rdi);
      a_.pop(x86::rsi);
      a_.pop(x86::rbx);
      a_.pop(x86::rbp);
      a_.ret();
    }
    else
    {
      a_.add(x86::esp, asmjit::Imm(static_cast<std::int32_t>(kFrameSize)));
      a_.pop(x86::edi);
      a_.pop(x86::esi);
      a_.pop(x86::ebx);
      a_.pop(x86::ebp);
      a_.ret(asmjit::Imm(4));
    }
  }

 private:
  Compiler<Traits>& cc_;
  asmjit::x86::Assembler& a_;
  asmjit::Label find_module_;
  asmjit::Label get_proc_;
  asmjit::Label epilogue_;
  asmjit::Label fail_epilogue_;
};

// Common prologue boilerplate for standalone modules: emits the module label,
// resolves the dependency symbols, and returns the ready-to-use emitter.
template <class Traits>
auto make_emit(Compiler<Traits>& cc) -> MmEmit<Traits>
{
  auto find_module = *cc.get_symbol(FindModuleByNameModule<Traits>::symbol);
  auto get_proc = *cc.get_symbol(GetProcAddressModule<Traits>::symbol);
  return MmEmit<Traits>(cc, find_module, get_proc);
}

}  // namespace vein::codegen::mm
