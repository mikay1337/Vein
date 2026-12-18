#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <asmjit/core.h>
#include <asmjit/x86.h>

#include "vein/codegen/call.hpp"
#include "vein/codegen/compiler.hpp"
#include "vein/codegen/resolver.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

// Converts an ASCII module name to UTF-16 (with NUL).
inline auto to_wide(std::string_view ascii) -> std::vector<wchar_t>
{
  std::vector<wchar_t> wide;
  wide.reserve(ascii.size() + 1);
  for (char c : ascii)
    wide.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
  wide.push_back(L'\0');
  return wide;
}

namespace detail
{

// Emits a direct call to a sibling shellcode module label. `find_module` and
// `find_export` are the labels inside the SAME flattened image, so the call
// is rel32 on x86 and RIP-relative on x64; asmjit resolves cross-label calls
// when the image is flattened against a concrete base.
template <class Traits>
void call_sibling(Compiler<Traits>& cc, asmjit::Label target)
{
  cc.assembler().call(target);
}

// ---------------------------------------------------------------------------
// Common tail for GetProcAddressModule / LoadLibraryModule:
//
//   input : rcx=module base, rdx=name/remote string ptr   (x64)
//           [ebp+8]=module, [ebp+12]=name                  (x86)
//   output: rax/eax = procedure address (forwarder resolved) or 0
//
// The working set lives in registers/stack locals owned by the caller frame:
//   x64: rbx = module base, rsi = name ptr, r12d = retries left,
//        rsp - 0x100 .. +0x?? -- wide scratch at [rsp+0x20..0x1FF] (192 bytes
//        reserved by caller frame below locals)
//   x86: edi = module base, ebx = name ptr, [ebp-0x30] = retries left
//        (frame: push ebp / mov ebp,esp / push ebx,esi,edi / sub esp,0xF0;
//         wide scratch at [ebp-0xF0..ebp-0x30], retries at [ebp-0x2C],
//         saved module at [ebp-0x28], saved name at [ebp-0x24],
//         ord-safe forwarder ptr at [ebp-0x20])
//
// Requires find_module / find_export labels already emitted (module deps).
// Stub calls follow the Win64 / stdcall conventions of FindModuleByName
// (1 arg) and FindExport (2 args); this helper emits the argument setup.
// ---------------------------------------------------------------------------
template <class Traits>
void emit_resolve_common(Compiler<Traits>& cc, asmjit::Label find_module, asmjit::Label find_export)
{
  auto& a = cc.assembler();
  namespace x86 = asmjit::x86;

  if constexpr (Traits::is_x64)
  {
    // rbx = module base, rsi = name ptr, r12d = retries (init 2).
    // Wide scratch: [rsp+0x20 .. rsp+0x11F] (caller reserved 0x120 bytes).
    auto retry = a.new_label();
    auto fwd_found = a.new_label();
    auto no_fwd = a.new_label();
    auto split = a.new_label();
    auto suffix_dot = a.new_label();
    auto suffix_done = a.new_label();
    auto fail = a.new_label();
    auto epilogue = a.new_label();

    a.mov(x86::r12d, asmjit::Imm(2));
    a.bind(retry);
    a.mov(x86::rcx, x86::rbx);
    a.mov(x86::rdx, x86::rsi);
    call_sibling(cc, find_export);
    a.test(x86::rax, x86::rax);
    a.je(fail);
    a.mov(x86::rcx, asmjit::Imm(static_cast<std::int64_t>(0x8000000000000000ull)));
    a.test(x86::rax, x86::rcx);
    a.je(no_fwd);
    a.jmp(fwd_found);
    (void)split;
    (void)suffix_dot;
    (void)suffix_done;

    a.bind(no_fwd);
    a.jmp(epilogue);

    a.bind(fwd_found);
    // rax & ~0x8000... = forwarder string ptr (char* "DLL.Func\0").
    a.mov(x86::rdx, asmjit::Imm(static_cast<std::int64_t>(0x8000000000000000ull)));
    a.xor_(x86::rax, x86::rdx);
    // Copy DLL part to wide scratch as UTF-16, append L".dll".
    a.lea(x86::r14, x86::ptr(x86::rsp, 0x20));  // wide buf
    a.xor_(x86::r8d, x86::r8d);                  // i = 0
    auto copy_loop = a.new_label();
    auto copy_done = a.new_label();
    a.bind(copy_loop);
    a.movzx(x86::r9d, x86::byte_ptr(x86::rax, x86::r8));
    a.test(x86::r9d, x86::r9d);
    a.je(copy_done);
    a.cmp(x86::r9d, asmjit::Imm('.'));
    a.je(copy_done);
    a.mov(x86::word_ptr(x86::r14, x86::r8, 1), x86::r9w);
    a.inc(x86::r8d);
    a.cmp(x86::r8d, asmjit::Imm(64));
    a.jb(copy_loop);
    a.bind(copy_done);
    // Append ".dll" + NUL.
    auto suffix = a.new_label();
    a.bind(suffix);
    a.mov(x86::word_ptr(x86::r14, x86::r8, 1), asmjit::Imm('.'));
    a.inc(x86::r8d);
    a.mov(x86::word_ptr(x86::r14, x86::r8, 1), asmjit::Imm('d'));
    a.inc(x86::r8d);
    a.mov(x86::word_ptr(x86::r14, x86::r8, 1), asmjit::Imm('l'));
    a.inc(x86::r8d);
    a.mov(x86::word_ptr(x86::r14, x86::r8, 1), asmjit::Imm('l'));
    a.inc(x86::r8d);
    a.mov(x86::word_ptr(x86::r14, x86::r8, 1), asmjit::Imm(0));
    // FindModuleByName(wide_buf)
    a.lea(x86::rcx, x86::ptr(x86::rsp, 0x20));
    // Skip past the '.' in rax: name = strchr(fwd,'.')+1.
    a.xor_(x86::r8d, x86::r8d);
    auto find_dot = a.new_label();
    auto dot_found = a.new_label();
    a.bind(find_dot);
    a.movzx(x86::r9d, x86::byte_ptr(x86::rax, x86::r8));
    a.test(x86::r9d, x86::r9d);
    a.je(fail);
    a.cmp(x86::r9d, asmjit::Imm('.'));
    a.je(dot_found);
    a.inc(x86::r8d);
    a.jmp(find_dot);
    a.bind(dot_found);
    a.mov(x86::rsi, x86::rax);
    a.lea(x86::rsi, x86::ptr(x86::rax, x86::r8, 0, 1));  // fwd + i + 1: name ptr
    // NOTE: above lea uses scale encoding via ptr(base,index,shift,offset):
    // ptr(rax, r8, 0, 1) = rax + r8*1 + 1. Correct.
    a.lea(x86::rcx, x86::ptr(x86::rsp, 0x20));
    call_sibling(cc, find_module);
    a.test(x86::rax, x86::rax);
    a.je(fail);
    a.mov(x86::rbx, x86::rax);  // target module
    // rsi already = func name ptr.
    a.dec(x86::r12d);
    a.js(fail);
    a.jmp(retry);

    a.bind(fail);
    a.xor_(x86::eax, x86::eax);
    a.bind(epilogue);
    // rax holds result (0 on fail, proc on success). Callee epilogue in caller.
  }
  else
  {
    // Frame owned by caller:
    // push ebp; mov ebp,esp; push ebx; push esi; push edi; sub esp,0xF0.
    // edi = module base, ebx = name ptr.
    // [ebp-0x2C]=retries, [ebp-0x28]=module, [ebp-0x24]=name,
    // [ebp-0x20]=forwarder ptr copy, wide scratch [ebp-0xF0..ebp-0x30].
    auto retry = a.new_label();
    auto fwd_found = a.new_label();
    auto no_fwd = a.new_label();
    auto fail = a.new_label();
    auto epilogue = a.new_label();

    a.mov(x86::dword_ptr(x86::ebp, -0x2C), asmjit::Imm(2));
    a.bind(retry);
    a.push(x86::ebx);  // name (arg2, pushed first)
    a.push(x86::edi);  // module (arg1)
    call_sibling(cc, find_export);
    // stdcall callee cleans 8 bytes.
    a.test(x86::eax, x86::eax);
    a.je(fail);
    a.test(x86::eax, asmjit::Imm(0x80000000));
    a.je(no_fwd);
    a.jmp(fwd_found);

    a.bind(no_fwd);
    a.jmp(epilogue);

    a.bind(fwd_found);
    a.xor_(x86::eax, asmjit::Imm(0x80000000));  // strip tag
    a.mov(x86::dword_ptr(x86::ebp, -0x20), x86::eax);  // fwd ptr
    // wide scratch at ebp-0xF0, size 0xC0 (96 wchars max).
    a.lea(x86::esi, x86::dword_ptr(x86::ebp, -0xF0));  // wide buf
    a.xor_(x86::ecx, x86::ecx);                          // i = 0
    auto copy_loop = a.new_label();
    auto copy_done = a.new_label();
    a.bind(copy_loop);
    a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x20));
    a.movzx(x86::edx, x86::byte_ptr(x86::edx, x86::ecx));
    a.test(x86::edx, x86::edx);
    a.je(copy_done);
    a.cmp(x86::edx, asmjit::Imm('.'));
    a.je(copy_done);
    a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), x86::dx);
    a.inc(x86::ecx);
    a.cmp(x86::ecx, asmjit::Imm(64));
    a.jb(copy_loop);
    a.bind(copy_done);
    a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('.'));
    a.inc(x86::ecx);
    a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('d'));
    a.inc(x86::ecx);
    a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('l'));
    a.inc(x86::ecx);
    a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm('l'));
    a.inc(x86::ecx);
    a.mov(x86::word_ptr(x86::esi, x86::ecx, 1), asmjit::Imm(0));
    // name = fwd + index_of('.') + 1
    a.mov(x86::ecx, asmjit::Imm(0));
    auto find_dot = a.new_label();
    auto dot_found = a.new_label();
    a.bind(find_dot);
    a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x20));
    a.movzx(x86::edx, x86::byte_ptr(x86::edx, x86::ecx));
    a.test(x86::edx, x86::edx);
    a.je(fail);
    a.cmp(x86::edx, asmjit::Imm('.'));
    a.je(dot_found);
    a.inc(x86::ecx);
    a.jmp(find_dot);
    a.bind(dot_found);
    a.mov(x86::edx, x86::dword_ptr(x86::ebp, -0x20));
    a.lea(x86::edx, x86::ptr(x86::edx, x86::ecx, 0, 1));  // name ptr
    a.mov(x86::dword_ptr(x86::ebp, -0x24), x86::edx);     // save name
    // edi = FindModuleByName(wide_buf)
    a.lea(x86::eax, x86::dword_ptr(x86::ebp, -0xF0));
    a.push(x86::eax);
    call_sibling(cc, find_module);
    a.test(x86::eax, x86::eax);
    a.je(fail);
    a.mov(x86::edi, x86::eax);  // target module
    a.mov(x86::ebx, x86::dword_ptr(x86::ebp, -0x24));  // name
    a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x2C));
    a.dec(x86::eax);
    a.mov(x86::dword_ptr(x86::ebp, -0x2C), x86::eax);
    a.js(fail);
    a.jmp(retry);

    a.bind(fail);
    a.xor_(x86::eax, x86::eax);
    a.bind(epilogue);
    // rax/eax = result. Caller owns epilogue.
  }
}

}  // namespace detail

// ---------------------------------------------------------------------------
// GetModuleHandle module: (const wchar_t* name) -> void*
// Thin wrapper over FindModuleByName (the walker is already name-based).
// ---------------------------------------------------------------------------
template <class Traits>
struct GetModuleHandleModule
{
  using requirements = depends_on<FindModuleByNameModule<Traits>>;
  static constexpr auto symbol = Symbol("GetModuleHandle");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    auto label = cc.assembler().new_label();
    cc.assembler().bind(label);
    cc.assembler().jmp(*cc.get_symbol(FindModuleByNameModule<Traits>::symbol));
    return label;
  }
};

// ---------------------------------------------------------------------------
// GetProcAddress module: (void* module, const char* name) -> void*
// Calls FindExport; if the result is forwarder-tagged, resolves
// "DLL.Func" via FindModuleByName + FindExport (max 2 hops).
// ---------------------------------------------------------------------------
template <class Traits>
struct GetProcAddressModule
{
  using requirements = depends_on<FindExportModule<Traits>, FindModuleByNameModule<Traits>>;
  static constexpr auto symbol = Symbol("GetProcAddress");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;
    auto label = a.new_label();
    a.bind(label);

    auto find_export = *cc.get_symbol(FindExportModule<Traits>::symbol);
    auto find_module = *cc.get_symbol(FindModuleByNameModule<Traits>::symbol);

    if constexpr (Traits::is_x64)
    {
      // 7 pushes => rsp 16-byte aligned at entry; sub 0x140 (scratch) keeps it.
      a.push(x86::rbx);
      a.push(x86::rsi);
      a.push(x86::rdi);
      a.push(x86::r12);
      a.push(x86::r13);
      a.push(x86::r14);
      a.push(x86::r15);
      a.sub(x86::rsp, asmjit::Imm(0x140));  // locals + wide scratch (0x20..0x11F)
      a.mov(x86::rbx, x86::rcx);            // module base
      a.mov(x86::rsi, x86::rdx);            // name ptr
      detail::emit_resolve_common(cc, find_module, find_export);
      a.add(x86::rsp, asmjit::Imm(0x140));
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
      a.push(x86::ebp);
      a.mov(x86::ebp, x86::esp);
      a.push(x86::ebx);
      a.push(x86::esi);
      a.push(x86::edi);
      a.sub(x86::esp, asmjit::Imm(0xF0));
      a.mov(x86::edi, x86::dword_ptr(x86::ebp, 8));   // module
      a.mov(x86::ebx, x86::dword_ptr(x86::ebp, 12));  // name
      detail::emit_resolve_common(cc, find_module, find_export);
      a.add(x86::esp, asmjit::Imm(0xF0));
      a.pop(x86::edi);
      a.pop(x86::esi);
      a.pop(x86::ebx);
      a.pop(x86::ebp);
      a.ret(asmjit::Imm(8));  // stdcall, 2 args
    }
    return label;
  }
};

// ---------------------------------------------------------------------------
// LoadLibrary module: (const wchar_t* path) -> void*
// Resolves kernel32.LoadLibraryW fully in-target (PEB walk + export parse),
// then calls it. Argument is already wide (UTF-16), as LoadLibraryW needs.
// ---------------------------------------------------------------------------
template <class Traits>
struct LoadLibraryModule
{
  using requirements = depends_on<FindModuleByNameModule<Traits>, FindExportModule<Traits>, GetProcAddressModule<Traits>>;
  static constexpr auto symbol = Symbol("LoadLibraryW");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;
    auto label = a.new_label();
    a.bind(label);

    const std::vector<wchar_t> kernel_name = to_wide("kernel32.dll");
    auto kernel_label = cc.embed_data(kernel_name.data(), kernel_name.size() * sizeof(wchar_t));
    const std::string func_str = "LoadLibraryW";
    const std::vector<char> func_name(func_str.begin(), func_str.end());
    const std::vector<char> func_name_nul = [&] {
      std::vector<char> v = func_name;
      v.push_back('\0');
      return v;
    }();
    auto func_label = cc.embed_data(func_name_nul.data(), func_name_nul.size());

    auto find_module = *cc.get_symbol(FindModuleByNameModule<Traits>::symbol);
    auto find_export = *cc.get_symbol(FindExportModule<Traits>::symbol);
    auto get_proc = *cc.get_symbol(GetProcAddressModule<Traits>::symbol);
    (void)find_export;

    if constexpr (Traits::is_x64)
    {
      // 7 pushes => aligned; sub 40 for shadow space + alignment pad.
      a.push(x86::rbx);
      a.push(x86::rsi);
      a.push(x86::rdi);
      a.push(x86::r12);
      a.push(x86::r13);
      a.push(x86::r14);
      a.push(x86::r15);
      // Entry rsp%16==8; 7 pushes (56B) leave rsp%16==0, so `sub rsp,32`
      // (shadow space) keeps rsp%16==0 at every `call` below. (sub 40 would
      // misalign by 8 -- proven fatal: real LoadLibraryW faults on it.)
      a.sub(x86::rsp, asmjit::Imm(32));
      // path lives in r12 across the get_proc sibling call: GetProcAddress's
      // resolve tail uses rbx as module base and returns with rbx clobbered,
      // so caching path in rbx would pass kernel32's base as the path.
      a.mov(x86::r12, x86::rcx);  // path
      a.lea(x86::rcx, x86::ptr(kernel_label));
      detail::call_sibling(cc, find_module);
      a.test(x86::rax, x86::rax);
      auto fail = a.new_label();
      a.je(fail);
      a.mov(x86::rcx, x86::rax);  // kernel32 base
      a.lea(x86::rdx, x86::ptr(func_label));
      // GetProcAddress (not raw FindExport): kernel32 exports are commonly
      // forwarded to kernelbase; FindExport would return a tagged string
      // pointer and `call rax` below would jump into 0x8000... space.
      detail::call_sibling(cc, get_proc);
      a.test(x86::rax, x86::rax);
      a.je(fail);
      a.mov(x86::rcx, x86::r12);  // path arg
      a.call(x86::rax);
      a.add(x86::rsp, asmjit::Imm(32));
      a.pop(x86::r15);
      a.pop(x86::r14);
      a.pop(x86::r13);
      a.pop(x86::r12);
      a.pop(x86::rdi);
      a.pop(x86::rsi);
      a.pop(x86::rbx);
      a.ret();
      a.bind(fail);
      a.xor_(x86::eax, x86::eax);
      a.add(x86::rsp, asmjit::Imm(32));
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
      a.push(x86::ebp);
      a.mov(x86::ebp, x86::esp);
      a.push(x86::ebx);
      a.push(x86::esi);
      a.push(x86::edi);
      a.mov(x86::ebx, x86::dword_ptr(x86::ebp, 8));  // path

      a.lea(x86::eax, x86::ptr(kernel_label));
      a.push(x86::eax);
      detail::call_sibling(cc, find_module);
      // stdcall callee cleans 4 bytes.
      a.test(x86::eax, x86::eax);
      auto fail = a.new_label();
      a.je(fail);
      a.mov(x86::edi, x86::eax);  // kernel32 base
      a.lea(x86::eax, x86::ptr(func_label));
      a.push(x86::eax);   // name (arg2)
      a.push(x86::edi);   // module (arg1)
      detail::call_sibling(cc, get_proc);  // forwarder-following (see x64 note)
      // stdcall callee cleans 8 bytes.
      a.test(x86::eax, x86::eax);
      a.je(fail);
      a.push(x86::ebx);  // path
      a.call(x86::eax);  // LoadLibraryW is stdcall: callee cleans the arg.
      a.pop(x86::edi);
      a.pop(x86::esi);
      a.pop(x86::ebx);
      a.pop(x86::ebp);
      a.ret(asmjit::Imm(4));
      a.bind(fail);
      a.xor_(x86::eax, x86::eax);
      a.pop(x86::edi);
      a.pop(x86::esi);
      a.pop(x86::ebx);
      a.pop(x86::ebp);
      a.ret(asmjit::Imm(4));
    }
    return label;
  }
};

}  // namespace vein::codegen
