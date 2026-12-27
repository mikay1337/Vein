#pragma once

#include <cstdint>

#include <asmjit/core.h>
#include <asmjit/x86.h>

#include "vein/codegen/compiler.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

inline constexpr Symbol k_symbol_find_module = "FindModuleByName";
inline constexpr Symbol k_symbol_find_export = "FindExport";

namespace detail
{

// Loads the PEB pointer into `out` (segment override per target arch):
// x86 `mov eax, fs:[0x30]`, x64 `mov rax, gs:[0x60]` (TEB.ProcessEnvironmentBlock;
// fs:[0x18]/gs:[0x30] are TEB.Self and must NOT be used here).
template <class Traits>
void load_peb(Compiler<Traits>& cc, asmjit::x86::Gp out)
{
  auto& a = cc.assembler();
  // Absolute memory operand (segment override via set_segment):
  // x86 `mov eax, fs:[0x18]`, x64 `mov rax, gs:[0x30]`.
  auto mem = asmjit::x86::Mem(static_cast<std::uint64_t>(Traits::teb_offset),
                              static_cast<std::uint32_t>(Traits::pointer_size));
  if constexpr (Traits::is_x64)
    mem.set_segment(asmjit::x86::gs);
  else
    mem.set_segment(asmjit::x86::fs);
  a.mov(out, mem);
}

// Folds an ASCII letter in a 32-bit register to lower case (in place):
// if 'A' <= c <= 'Z' then c += 32. Caller provides the "done" label.
template <class Traits>
void fold_ascii_lower(Compiler<Traits>& cc, asmjit::x86::Gp reg32, asmjit::Label done)
{
  auto& a = cc.assembler();
  a.cmp(reg32, asmjit::Imm('A'));
  a.jb(done);
  a.cmp(reg32, asmjit::Imm('Z'));
  a.ja(done);
  a.add(reg32, asmjit::Imm(32));
  a.bind(done);
}

}  // namespace detail

// ---------------------------------------------------------------------------
// FindModuleByName: (const wchar_t* name) -> void* module base or nullptr
// Walks PEB.Ldr.InMemoryOrderModuleList (entry pointer == LIST_ENTRY, so all
// Traits LDR offsets are link-relative), comparing BaseDllName against the
// argument with ASCII case folding.
//
// Calling convention: x86 stdcall (ret 4, arg at [ebp+8]); x64 Win64 (rcx).
// ---------------------------------------------------------------------------
template <class Traits>
struct FindModuleByNameModule
{
  using requirements = depends_on<>;
  static constexpr auto symbol = Symbol("FindModuleByName");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;

    auto label = a.new_label();
    a.bind(label);

    if constexpr (Traits::is_x64)
    {
      // name=rsi, peb=rax, ldr=rdx, head=r8, entry(link)=r9, len=r10d,
      // buf=r11, strlen extra=rbx, j=r12d, cha=r13d, chb=r14d.
      // 7 pushes => rsp 16-byte aligned (entry rsp%16==8, -56 => 0).
      a.push(x86::rbx);
      a.push(x86::rsi);
      a.push(x86::rdi);
      a.push(x86::r12);
      a.push(x86::r13);
      a.push(x86::r14);
      a.push(x86::r15);
      a.mov(x86::rsi, x86::rcx);  // name
      detail::load_peb(cc, x86::rax);
      a.mov(x86::rdx, x86::ptr(x86::rax, static_cast<int32_t>(Traits::peb_ldr_offset)));
      a.lea(x86::r8, x86::ptr(x86::rdx, static_cast<int32_t>(Traits::ldr_in_memory_order_offset)));
      a.mov(x86::r9, x86::ptr(x86::r8, static_cast<int32_t>(Traits::ldr_entry_flink_offset)));

      auto loop = a.new_label();
      auto next_entry = a.new_label();
      auto mismatch = a.new_label();
      auto len_loop = a.new_label();
      auto len_done = a.new_label();
      auto cmp_loop = a.new_label();
      auto cmp_done = a.new_label();
      auto fold_a_done = a.new_label();
      auto fold_b_done = a.new_label();
      auto done = a.new_label();
      auto epilogue = a.new_label();
      auto len_scan = a.new_label();

      a.bind(loop);
      a.cmp(x86::r9, x86::r8);
      a.je(done);
      a.movzx(x86::r10d, x86::word_ptr(x86::r9, static_cast<int32_t>(Traits::ldr_entry_base_dll_name_offset)));
      a.shr(x86::r10d, asmjit::Imm(1));  // bytes -> wchar count
      a.mov(x86::r11, x86::ptr(x86::r9, static_cast<int32_t>(Traits::ldr_entry_base_dll_name_buffer_offset)));

      // NOTE on structure: len_loop/cmp_loop are emitted AFTER the loop
      // header in code order (header, then loop bodies below, then
      // mismatch/next_entry). The previous inline emission placed the
      // cmp_done success block before mismatch, and asmjit's label
      // resolution for the short backward jmp(len_loop) landed inside the
      // cmp instruction. Emitting bodies in execution order avoids it.
      a.jmp(len_loop);

      a.bind(mismatch);
      a.bind(next_entry);
      a.mov(x86::r9, x86::ptr(x86::r9, static_cast<int32_t>(Traits::ldr_entry_flink_offset)));
      a.jmp(loop);

      a.bind(len_loop);
      a.xor_(x86::ebx, x86::ebx);
      a.bind(len_scan);
      a.cmp(x86::word_ptr(x86::rsi, x86::rbx, 1), asmjit::Imm(0));
      a.je(len_done);
      a.inc(x86::ebx);
      a.jmp(len_scan);
      a.bind(len_done);
      a.cmp(x86::ebx, x86::r10d);
      a.jne(mismatch);

      a.xor_(x86::r12d, x86::r12d);
      a.bind(cmp_loop);
      a.cmp(x86::r12d, x86::r10d);
      a.jae(cmp_done);
      a.movzx(x86::r13d, x86::word_ptr(x86::r11, x86::r12, 1));
      a.movzx(x86::r14d, x86::word_ptr(x86::rsi, x86::r12, 1));
      detail::fold_ascii_lower(cc, x86::r13d, fold_a_done);
      detail::fold_ascii_lower(cc, x86::r14d, fold_b_done);
      a.cmp(x86::r13d, x86::r14d);
      a.jne(mismatch);
      a.inc(x86::r12d);
      a.jmp(cmp_loop);
      a.bind(cmp_done);
      a.mov(x86::rax, x86::ptr(x86::r9, static_cast<int32_t>(Traits::ldr_entry_dll_base_offset)));
      a.jmp(epilogue);
      a.bind(done);
      a.xor_(x86::eax, x86::eax);
      a.bind(epilogue);
      a.pop(x86::r15);
      a.pop(x86::r14);
      a.pop(x86::r13);
      a.pop(x86::r12);
      a.pop(x86::rdi);
      a.pop(x86::rsi);
      a.pop(x86::rbx);
      a.ret();
    }
    else
    {
      // Frame: push ebp; mov ebp,esp; push ebx,esi,edi; sub esp,0x18.
      // Saved regs occupy [ebp-4]=ebx, [ebp-8]=esi, [ebp-0xC]=edi, so locals
      // start at ebp-0x10: [ebp-0x10]=len_chars, [ebp-0x14]=buf, [ebp-0x18]=j
      // (spare), [ebp-0x1C]=cha, [ebp-0x20]=chb. (Writing locals at ebp-4/-8
      // would clobber the callee-saved regs on the way out -- proven fatal.)
      // Locals: [ebp-0x10]=len_chars, [ebp-0x14]=buf, [ebp-0x18]=j,
      //         [ebp-0x1C]=cha, [ebp-0x20]=chb.
      // Registers: ebx=name, ecx=ldr/temp, edx=head, esi=entry(link), eax=temp.
      a.push(x86::ebp);
      a.mov(x86::ebp, x86::esp);
      a.push(x86::ebx);
      a.push(x86::esi);
      a.push(x86::edi);
      a.sub(x86::esp, asmjit::Imm(0x18));
      a.mov(x86::ebx, x86::dword_ptr(x86::ebp, 8));  // name
      detail::load_peb(cc, x86::eax);
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, static_cast<int32_t>(Traits::peb_ldr_offset)));
      a.lea(x86::edx, x86::dword_ptr(x86::ecx, static_cast<int32_t>(Traits::ldr_in_memory_order_offset)));
      a.mov(x86::esi, x86::dword_ptr(x86::edx, static_cast<int32_t>(Traits::ldr_entry_flink_offset)));

      auto loop = a.new_label();
      auto done = a.new_label();
      auto next_entry = a.new_label();
      auto mismatch = a.new_label();
      auto len_loop = a.new_label();
      auto len_done = a.new_label();
      auto cmp_loop = a.new_label();
      auto cmp_done = a.new_label();
      auto fold_a_done = a.new_label();
      auto fold_b_done = a.new_label();
      auto epilogue = a.new_label();
      auto len_scan = a.new_label();

      a.bind(loop);
      a.cmp(x86::esi, x86::edx);
      a.je(done);
      a.movzx(x86::eax, x86::word_ptr(x86::esi, static_cast<int32_t>(Traits::ldr_entry_base_dll_name_offset)));
      a.shr(x86::eax, asmjit::Imm(1));
      a.mov(x86::dword_ptr(x86::ebp, -0x10), x86::eax);
      a.mov(x86::eax, x86::dword_ptr(x86::esi, static_cast<int32_t>(Traits::ldr_entry_base_dll_name_buffer_offset)));
      a.mov(x86::dword_ptr(x86::ebp, -0x14), x86::eax);

      a.jmp(len_loop);

      a.bind(mismatch);
      a.bind(next_entry);
      a.mov(x86::esi, x86::dword_ptr(x86::esi, static_cast<int32_t>(Traits::ldr_entry_flink_offset)));
      a.jmp(loop);

      a.bind(len_loop);
      a.xor_(x86::eax, x86::eax);
      a.bind(len_scan);
      a.cmp(x86::word_ptr(x86::ebx, x86::eax, 1), asmjit::Imm(0));
      a.je(len_done);
      a.inc(x86::eax);
      a.jmp(len_scan);
      a.bind(len_done);
      a.cmp(x86::eax, x86::dword_ptr(x86::ebp, -0x10));
      a.jne(mismatch);

      a.mov(x86::dword_ptr(x86::ebp, -0x18), asmjit::Imm(0));
      a.bind(cmp_loop);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x18));
      a.cmp(x86::eax, x86::dword_ptr(x86::ebp, -0x10));
      a.jae(cmp_done);
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x14));  // buf
      a.movzx(x86::eax, x86::word_ptr(x86::ecx, x86::eax, 1));
      a.mov(x86::dword_ptr(x86::ebp, -0x1C), x86::eax);  // cha
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x18));  // j
      a.movzx(x86::eax, x86::word_ptr(x86::ebx, x86::ecx, 1));
      a.mov(x86::dword_ptr(x86::ebp, -0x20), x86::eax);  // chb
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x1C));
      detail::fold_ascii_lower(cc, x86::eax, fold_a_done);
      a.mov(x86::dword_ptr(x86::ebp, -0x1C), x86::eax);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x20));
      detail::fold_ascii_lower(cc, x86::eax, fold_b_done);
      a.mov(x86::dword_ptr(x86::ebp, -0x20), x86::eax);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x1C));
      a.cmp(x86::eax, x86::dword_ptr(x86::ebp, -0x20));
      a.jne(mismatch);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x18));
      a.inc(x86::eax);
      a.mov(x86::dword_ptr(x86::ebp, -0x18), x86::eax);
      a.jmp(cmp_loop);
      a.bind(cmp_done);
      a.mov(x86::eax, x86::dword_ptr(x86::esi, static_cast<int32_t>(Traits::ldr_entry_dll_base_offset)));
      a.jmp(epilogue);
      a.bind(done);
      a.xor_(x86::eax, x86::eax);
      a.bind(epilogue);
      a.add(x86::esp, asmjit::Imm(0x18));
      a.pop(x86::edi);
      a.pop(x86::esi);
      a.pop(x86::ebx);
      a.pop(x86::ebp);
      a.ret(asmjit::Imm(4));
    }
    return label;
  }
};

// ---------------------------------------------------------------------------
// FindExport: (void* module_base, const char* name) -> void* proc or nullptr
// Parses the export directory (names are case-sensitive). If the resolved
// RVA falls inside the export directory range the result is a forwarder
// string pointer with the top bit set; GetProcAddressModule follows it.
// IMAGE_EXPORT_DIRECTORY offsets: NumberOfNames +24, AddressOfFunctions +28,
// AddressOfNames +32, AddressOfNameOrdinals +36.
// ---------------------------------------------------------------------------
template <class Traits>
struct FindExportModule
{
  using requirements = depends_on<>;
  static constexpr auto symbol = Symbol("FindExport");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;

    auto label = a.new_label();
    a.bind(label);

    if constexpr (Traits::is_x64)
    {
      // rbx=base, rsi=name, r12=k, r13d/r14d=chars. Locals at [rsp+..]:
      // +0 exp_rva, +8 exp_size, +16 num_names, +24 funcs, +32 names,
      // +40 ords, +48 i. 7 pushes + sub 64 keeps rsp 16-byte aligned.
      a.push(x86::rbx);
      a.push(x86::rsi);
      a.push(x86::rdi);
      a.push(x86::r12);
      a.push(x86::r13);
      a.push(x86::r14);
      a.push(x86::r15);
      a.sub(x86::rsp, asmjit::Imm(64));
      a.mov(x86::rbx, x86::rcx);  // base
      a.mov(x86::rsi, x86::rdx);  // name

      auto is64 = a.new_label();
      auto have_rva = a.new_label();
      auto loop = a.new_label();
      auto scmp_loop = a.new_label();
      auto next_name = a.new_label();
      auto match = a.new_label();
      auto no_fwd = a.new_label();
      auto not_found = a.new_label();
      auto epilogue = a.new_label();

      a.mov(x86::eax, x86::dword_ptr(x86::rbx, 0x3C));  // e_lfanew
      a.lea(x86::r8, x86::ptr(x86::rbx, x86::rax));     // nt headers
      a.lea(x86::rcx, x86::ptr(x86::r8, 24));           // optional header
      a.cmp(x86::word_ptr(x86::rcx), asmjit::Imm(0x20B));
      a.je(is64);
      a.mov(x86::eax, x86::dword_ptr(x86::rcx, 96));  // PE32 export RVA
      a.mov(x86::qword_ptr(x86::rsp, 0), x86::rax);
      a.mov(x86::eax, x86::dword_ptr(x86::rcx, 100));  // PE32 export size
      a.mov(x86::qword_ptr(x86::rsp, 8), x86::rax);
      a.jmp(have_rva);
      a.bind(is64);
      a.mov(x86::eax, x86::dword_ptr(x86::rcx, 112));  // PE32+ export RVA
      a.mov(x86::qword_ptr(x86::rsp, 0), x86::rax);
      a.mov(x86::eax, x86::dword_ptr(x86::rcx, 116));  // PE32+ export size
      a.mov(x86::qword_ptr(x86::rsp, 8), x86::rax);
      a.bind(have_rva);

      a.mov(x86::rax, x86::qword_ptr(x86::rsp, 0));
      a.lea(x86::r9, x86::ptr(x86::rbx, x86::rax));  // export directory
      a.mov(x86::eax, x86::dword_ptr(x86::r9, 24));  // NumberOfNames
      a.mov(x86::qword_ptr(x86::rsp, 16), x86::rax);
      a.mov(x86::eax, x86::dword_ptr(x86::r9, 28));  // AddressOfFunctions
      a.lea(x86::rax, x86::ptr(x86::rbx, x86::rax));
      a.mov(x86::qword_ptr(x86::rsp, 24), x86::rax);
      a.mov(x86::eax, x86::dword_ptr(x86::r9, 32));  // AddressOfNames
      a.lea(x86::rax, x86::ptr(x86::rbx, x86::rax));
      a.mov(x86::qword_ptr(x86::rsp, 32), x86::rax);
      a.mov(x86::eax, x86::dword_ptr(x86::r9, 36));  // AddressOfNameOrdinals
      a.lea(x86::rax, x86::ptr(x86::rbx, x86::rax));
      a.mov(x86::qword_ptr(x86::rsp, 40), x86::rax);
      a.mov(x86::qword_ptr(x86::rsp, 48), asmjit::Imm(0));  // i = 0

      a.bind(loop);
      a.mov(x86::rax, x86::qword_ptr(x86::rsp, 48));
      a.cmp(x86::rax, x86::qword_ptr(x86::rsp, 16));
      a.jae(not_found);
      a.mov(x86::rdx, x86::qword_ptr(x86::rsp, 32));  // names[]
      a.mov(x86::eax, x86::dword_ptr(x86::rdx, x86::rax, 2));
      a.lea(x86::rdx, x86::ptr(x86::rbx, x86::rax));  // cur name ptr
      a.xor_(x86::r12d, x86::r12d);                   // k = 0
      a.bind(scmp_loop);
      a.movzx(x86::r13d, x86::byte_ptr(x86::rdx, x86::r12));
      a.movzx(x86::r14d, x86::byte_ptr(x86::rsi, x86::r12));
      a.cmp(x86::r13d, x86::r14d);
      a.jne(next_name);
      a.test(x86::r13d, x86::r13d);
      a.je(match);
      a.inc(x86::r12d);
      a.jmp(scmp_loop);
      a.bind(next_name);
      a.mov(x86::rax, x86::qword_ptr(x86::rsp, 48));
      a.inc(x86::rax);
      a.mov(x86::qword_ptr(x86::rsp, 48), x86::rax);
      a.jmp(loop);

      a.bind(match);
      a.mov(x86::rax, x86::qword_ptr(x86::rsp, 48));
      a.mov(x86::rcx, x86::qword_ptr(x86::rsp, 40));  // ordinals[]
      a.movzx(x86::eax, x86::word_ptr(x86::rcx, x86::rax, 1));
      a.mov(x86::rcx, x86::qword_ptr(x86::rsp, 24));           // functions[]
      a.mov(x86::eax, x86::dword_ptr(x86::rcx, x86::rax, 2));  // fn RVA
      a.cmp(x86::rax, x86::qword_ptr(x86::rsp, 0));
      a.jb(no_fwd);
      a.mov(x86::rcx, x86::rax);
      a.sub(x86::rcx, x86::qword_ptr(x86::rsp, 0));
      a.cmp(x86::rcx, x86::qword_ptr(x86::rsp, 8));
      a.jae(no_fwd);
      a.mov(x86::rdx, asmjit::Imm(static_cast<std::int64_t>(0x8000000000000000ull)));
      // Tag the ABSOLUTE string pointer (base+RVA), not the bare RVA:
      // consumers strip the tag and dereference rax directly.
      a.add(x86::rax, x86::rbx);
      a.or_(x86::rax, x86::rdx);  // tag: forwarder
      a.jmp(epilogue);
      a.bind(no_fwd);
      a.add(x86::rax, x86::rbx);
      a.jmp(epilogue);
      a.bind(not_found);
      a.xor_(x86::eax, x86::eax);
      a.bind(epilogue);
      a.add(x86::rsp, asmjit::Imm(64));
      a.pop(x86::r15);
      a.pop(x86::r14);
      a.pop(x86::r13);
      a.pop(x86::r12);
      a.pop(x86::rdi);
      a.pop(x86::rsi);
      a.pop(x86::rbx);
      a.ret();
    }
    else
    {
      // Frame: push ebp; mov ebp,esp; push ebx,esi,edi; sub esp,0x24.
      // Saved regs occupy [ebp-4]=ebx, [ebp-8]=esi, [ebp-0xC]=edi, so locals
      // start at ebp-0x10:
      // [ebp-0x10]=exp_rva, [ebp-0x14]=exp_size, [ebp-0x18]=num_names,
      // [ebp-0x1C]=funcs, [ebp-0x20]=names, [ebp-0x24]=ords, [ebp-0x28]=i,
      // [ebp-0x2C]=k. Registers: edi=base, ebx=name, esi=exp dir, eax/ecx/edx temp.
      a.push(x86::ebp);
      a.mov(x86::ebp, x86::esp);
      a.push(x86::ebx);
      a.push(x86::esi);
      a.push(x86::edi);
      a.sub(x86::esp, asmjit::Imm(0x30));
      a.mov(x86::edi, x86::dword_ptr(x86::ebp, 8));   // base
      a.mov(x86::ebx, x86::dword_ptr(x86::ebp, 12));  // name

      auto is64 = a.new_label();
      auto have_rva = a.new_label();
      auto loop = a.new_label();
      auto scmp_loop = a.new_label();
      auto next_name = a.new_label();
      auto match = a.new_label();
      auto no_fwd = a.new_label();
      auto not_found = a.new_label();
      auto epilogue = a.new_label();

      a.mov(x86::eax, x86::dword_ptr(x86::edi, 0x3C));  // e_lfanew
      a.lea(x86::esi, x86::ptr(x86::edi, x86::eax));    // nt headers
      a.lea(x86::eax, x86::ptr(x86::esi, 24));          // optional header
      a.cmp(x86::word_ptr(x86::eax), asmjit::Imm(0x20B));
      a.je(is64);
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, 96));
      a.mov(x86::dword_ptr(x86::ebp, -0x10), x86::ecx);
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, 100));
      a.mov(x86::dword_ptr(x86::ebp, -0x14), x86::ecx);
      a.jmp(have_rva);
      a.bind(is64);
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, 112));
      a.mov(x86::dword_ptr(x86::ebp, -0x10), x86::ecx);
      a.mov(x86::ecx, x86::dword_ptr(x86::eax, 116));
      a.mov(x86::dword_ptr(x86::ebp, -0x14), x86::ecx);
      a.bind(have_rva);

      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x10));
      a.lea(x86::esi, x86::ptr(x86::edi, x86::eax));  // export directory
      a.mov(x86::eax, x86::dword_ptr(x86::esi, 24));
      a.mov(x86::dword_ptr(x86::ebp, -0x18), x86::eax);
      a.mov(x86::eax, x86::dword_ptr(x86::esi, 28));
      a.add(x86::eax, x86::edi);
      a.mov(x86::dword_ptr(x86::ebp, -0x1C), x86::eax);
      a.mov(x86::eax, x86::dword_ptr(x86::esi, 32));
      a.add(x86::eax, x86::edi);
      a.mov(x86::dword_ptr(x86::ebp, -0x20), x86::eax);
      a.mov(x86::eax, x86::dword_ptr(x86::esi, 36));
      a.add(x86::eax, x86::edi);
      a.mov(x86::dword_ptr(x86::ebp, -0x24), x86::eax);
      a.mov(x86::dword_ptr(x86::ebp, -0x28), asmjit::Imm(0));

      a.bind(loop);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x28));
      a.cmp(x86::eax, x86::dword_ptr(x86::ebp, -0x18));
      a.jae(not_found);
      a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x20));  // names[]
      a.mov(x86::edx, x86::dword_ptr(x86::edx, x86::eax, 2));
      a.lea(x86::edx, x86::ptr(x86::edi, x86::edx));           // cur name ptr
      a.mov(x86::dword_ptr(x86::ebp, -0x2C), asmjit::Imm(0));  // k = 0
      a.bind(scmp_loop);
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x2C));
      a.movzx(x86::eax, x86::byte_ptr(x86::edx, x86::ecx));
      a.movzx(x86::ecx, x86::byte_ptr(x86::ebx, x86::ecx));
      a.cmp(x86::eax, x86::ecx);
      a.jne(next_name);
      a.test(x86::al, x86::al);
      a.je(match);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x2C));
      a.inc(x86::eax);
      a.mov(x86::dword_ptr(x86::ebp, -0x2C), x86::eax);
      a.jmp(scmp_loop);
      a.bind(next_name);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x28));
      a.inc(x86::eax);
      a.mov(x86::dword_ptr(x86::ebp, -0x28), x86::eax);
      a.jmp(loop);

      a.bind(match);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x28));
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x24));  // ordinals[]
      a.movzx(x86::eax, x86::word_ptr(x86::ecx, x86::eax, 1));
      a.mov(x86::ecx, x86::dword_ptr(x86::ebp, -0x1C));        // functions[]
      a.mov(x86::eax, x86::dword_ptr(x86::ecx, x86::eax, 2));  // fn RVA
      a.cmp(x86::eax, x86::dword_ptr(x86::ebp, -0x10));
      a.jb(no_fwd);
      a.mov(x86::ecx, x86::eax);
      a.sub(x86::ecx, x86::dword_ptr(x86::ebp, -0x10));
      a.cmp(x86::ecx, x86::dword_ptr(x86::ebp, -0x14));
      a.jae(no_fwd);
      a.add(x86::eax, x86::edi);                 // absolute string ptr (consumers deref it)
      a.or_(x86::eax, asmjit::Imm(0x80000000));  // tag: forwarder
      a.jmp(epilogue);
      a.bind(no_fwd);
      a.add(x86::eax, x86::edi);
      a.jmp(epilogue);
      a.bind(not_found);
      a.xor_(x86::eax, x86::eax);
      a.bind(epilogue);
      a.add(x86::esp, asmjit::Imm(0x30));
      a.pop(x86::edi);
      a.pop(x86::esi);
      a.pop(x86::ebx);
      a.pop(x86::ebp);
      a.ret(asmjit::Imm(8));
    }
    return label;
  }
};

}  // namespace vein::codegen
