#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <asmjit/core.h>
#include <asmjit/x86.h>

#include "vein/codegen/call.hpp"
#include "vein/codegen/compiler.hpp"
#include "vein/codegen/loader_types.hpp"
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

  // API-set forwarder targets (api-ms-win-*) are not in PEB->Ldr; the fallback
  // loads them by name through kernel32!LoadLibraryW (which resolves the
  // contract to the real host module).
  const auto kernel_wide = to_wide("kernel32.dll");
  auto kernel_wide_label = cc.embed_data(kernel_wide.data(), kernel_wide.size() * sizeof(wchar_t));
  const auto load_library_name = [] {
    std::vector<char> v{'L', 'o', 'a', 'd', 'L', 'i', 'b', 'r', 'a', 'r', 'y', 'W', '\0'};
    return v;
  }();
  auto load_library_label = cc.embed_data(load_library_name.data(), load_library_name.size());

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
    auto have_module = a.new_label();
    auto call_load_library = a.new_label();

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
    a.xor_(x86::r8d, x86::r8d);                 // i = 0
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
    a.jne(have_module);
    // API-set names (api-ms-win-*) are contract names: they are never in
    // PEB->Ldr. Resolve kernel32!LoadLibraryW (forwarder-aware) and let the
    // loader map the API set by that name; then retry the export lookup.
    a.lea(x86::rcx, x86::ptr(kernel_wide_label));
    call_sibling(cc, find_module);
    a.test(x86::rax, x86::rax);
    a.je(fail);
    a.mov(x86::rcx, x86::rax);
    a.lea(x86::rdx, x86::ptr(load_library_label));
    call_sibling(cc, find_export);
    a.test(x86::rax, x86::rax);
    a.je(fail);
    a.mov(x86::rdx, asmjit::Imm(static_cast<std::int64_t>(0x8000000000000000ull)));
    a.test(x86::rax, x86::rdx);
    a.je(call_load_library);
    // Forwarded LoadLibraryW: retry as a normal forwarder (tagged string).
    a.jmp(fwd_found);
    a.bind(call_load_library);
    a.mov(x86::r11, x86::rax);
    a.lea(x86::rcx, x86::ptr(x86::rsp, 0x20));  // "<api-set>.dll" wide
    a.call(x86::r11);
    a.test(x86::rax, x86::rax);
    a.je(fail);
    a.bind(have_module);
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
    auto have_module = a.new_label();
    auto call_load_library = a.new_label();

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
    a.xor_(x86::eax, asmjit::Imm(0x80000000));         // strip tag
    a.mov(x86::dword_ptr(x86::ebp, -0x20), x86::eax);  // fwd ptr
    // wide scratch at ebp-0xF0, size 0xC0 (96 wchars max).
    a.lea(x86::esi, x86::dword_ptr(x86::ebp, -0xF0));  // wide buf
    a.xor_(x86::ecx, x86::ecx);                        // i = 0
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
    a.jne(have_module);
    // API-set names are never in PEB->Ldr: resolve kernel32!LoadLibraryW and
    // let the loader map the contract name, then retry the export lookup.
    a.lea(x86::eax, x86::ptr(kernel_wide_label));
    a.push(x86::eax);
    call_sibling(cc, find_module);
    a.test(x86::eax, x86::eax);
    a.je(fail);
    a.lea(x86::ecx, x86::ptr(load_library_label));
    a.push(x86::ecx);  // name (arg2, pushed first)
    a.push(x86::eax);  // module (arg1)
    call_sibling(cc, find_export);
    a.test(x86::eax, x86::eax);
    a.je(fail);
    a.test(x86::eax, asmjit::Imm(0x80000000));
    a.jne(fwd_found);  // forwarded: retry through fwd_found
    a.bind(call_load_library);
    a.mov(x86::esi, x86::eax);
    a.lea(x86::eax, x86::ptr(x86::ebp, -0xF0));
    a.push(x86::eax);  // "<api-set>.dll"
    a.call(x86::esi);
    a.test(x86::eax, x86::eax);
    a.je(fail);
    a.bind(have_module);
    a.mov(x86::edi, x86::eax);                         // target module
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
  using requirements =
      depends_on<FindModuleByNameModule<Traits>, FindExportModule<Traits>, GetProcAddressModule<Traits>>;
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
      a.push(x86::eax);                    // name (arg2)
      a.push(x86::edi);                    // module (arg1)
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

// ---------------------------------------------------------------------------
// LoadLibraryEx module: (LoaderRequest* req) -> HMODULE
// InjectionType::LoadLibraryX calls this module. Resolves
// kernel32.LoadLibraryExW in-target, then calls
// LoadLibraryExW(req->path_ptr, NULL, req->dwFlags).
// req layout: see loader_types.hpp (dwFlags +0x00, path_ptr +0x08 both arches).
// ---------------------------------------------------------------------------
template <class Traits>
struct LoadLibraryExModule
{
  using requirements =
      depends_on<FindModuleByNameModule<Traits>, FindExportModule<Traits>, GetProcAddressModule<Traits>>;
  static constexpr auto symbol = Symbol("LoadLibraryExW");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;
    auto label = a.new_label();
    a.bind(label);

    // Reserve the request block in the RW data page (host fills it at deploy).
    const LoaderRequest<Traits> empty_req{};
    (void)cc.embed_data(k_symbol_loader_request, &empty_req, sizeof(empty_req));

    const std::vector<wchar_t> kernel_name = to_wide("kernel32.dll");
    auto kernel_label = cc.embed_data(kernel_name.data(), kernel_name.size() * sizeof(wchar_t));
    auto func_label = cc.embed_data("LoadLibraryExW", 15);  // includes NUL

    auto find_module = *cc.get_symbol(FindModuleByNameModule<Traits>::symbol);
    auto get_proc = *cc.get_symbol(GetProcAddressModule<Traits>::symbol);

    if constexpr (Traits::is_x64)
    {
      a.push(x86::rbx);
      a.push(x86::rsi);
      a.push(x86::rdi);
      a.push(x86::r12);
      a.push(x86::r13);
      a.push(x86::r14);
      a.push(x86::r15);
      a.sub(x86::rsp, asmjit::Imm(32));  // 7 pushes => aligned; shadow space
      a.mov(x86::r12, x86::rcx);         // req
      a.lea(x86::rcx, x86::ptr(kernel_label));
      detail::call_sibling(cc, find_module);
      a.test(x86::rax, x86::rax);
      auto fail = a.new_label();
      a.je(fail);
      a.mov(x86::rcx, x86::rax);
      a.lea(x86::rdx, x86::ptr(func_label));
      detail::call_sibling(cc, get_proc);
      a.test(x86::rax, x86::rax);
      a.je(fail);
      a.mov(x86::rcx, x86::qword_ptr(x86::r12, 0x08));  // path
      a.xor_(x86::edx, x86::edx);                       // hFile = NULL
      a.mov(x86::r8d, x86::dword_ptr(x86::r12, 0x00));  // dwFlags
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
      a.mov(x86::ebx, x86::dword_ptr(x86::ebp, 8));  // req
      a.lea(x86::eax, x86::ptr(kernel_label));
      a.push(x86::eax);
      detail::call_sibling(cc, find_module);
      a.test(x86::eax, x86::eax);
      auto fail = a.new_label();
      a.je(fail);
      a.mov(x86::edi, x86::eax);  // kernel32 base
      a.lea(x86::eax, x86::ptr(func_label));
      a.push(x86::eax);  // name (arg2)
      a.push(x86::edi);  // module (arg1)
      detail::call_sibling(cc, get_proc);
      a.test(x86::eax, x86::eax);
      a.je(fail);
      a.mov(x86::esi, x86::eax);  // LoadLibraryExW fn (survives pushes below)
      // Push args right-to-left: (flags, NULL placeholder, path); stdcall
      // callee cleans 12. The middle slot is zeroed after the pushes.
      a.push(x86::dword_ptr(x86::ebx, 0x00));              // arg3 = dwFlags
      a.push(x86::eax);                                    // arg2 placeholder (zeroed below)
      a.mov(x86::eax, x86::dword_ptr(x86::ebx, 0x08));     // path
      a.push(x86::eax);                                    // arg1 = path
      a.mov(x86::dword_ptr(x86::esp, 4), asmjit::Imm(0));  // arg2 = NULL (hFile)
      a.call(x86::esi);                                    // stdcall, callee cleans 12 bytes
      a.pop(x86::edi);
      a.pop(x86::esi);
      a.pop(x86::ebx);
      a.pop(x86::ebp);
      a.ret(asmjit::Imm(4));  // req argument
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

// ---------------------------------------------------------------------------
// LdrLoadDll module: (LoaderRequest* req) -> NTSTATUS (0 == success)
// Resolves ntdll.LdrLoadDll in-target, builds a UNICODE_STRING in a stack
// frame (Length/MaximumLength from the req path length is NOT available to
// the shellcode, so the host passes the wide length in dwFlags), calls
// LdrLoadDll(NULL, 0, &str, &base) and writes status/base through the
// req slots. Returns the NTSTATUS; base-or-NULL via the BasicExecution
// result only on success (the host reads base from result_slot).
// req layout: see loader_types.hpp. For LdrLoadDll, dwFlags carries the
// path length in WCHARs (host-filled), NOT loader flags -- LdrLoadDll's
// DllCharacteristics argument is always 0 here.
// ---------------------------------------------------------------------------
template <class Traits>
struct LdrLoadDllModule
{
  using requirements =
      depends_on<FindModuleByNameModule<Traits>, FindExportModule<Traits>, GetProcAddressModule<Traits>>;
  static constexpr auto symbol = Symbol("LdrLoadDll");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    auto& a = cc.assembler();
    namespace x86 = asmjit::x86;
    auto label = a.new_label();
    a.bind(label);

    // Reserve the request block in the RW data page (host fills it at deploy).
    const LoaderRequest<Traits> empty_req{};
    (void)cc.embed_data(k_symbol_loader_request, &empty_req, sizeof(empty_req));

    const std::vector<wchar_t> ntdll_name = to_wide("ntdll.dll");
    auto ntdll_label = cc.embed_data(ntdll_name.data(), ntdll_name.size() * sizeof(wchar_t));
    auto func_label = cc.embed_data("LdrLoadDll", 11);  // includes NUL

    auto find_module = *cc.get_symbol(FindModuleByNameModule<Traits>::symbol);
    auto get_proc = *cc.get_symbol(GetProcAddressModule<Traits>::symbol);

    if constexpr (Traits::is_x64)
    {
      // Frame: 7 pushes (aligned) + sub 0x60. Locals:
      //   UNICODE_STRING at [rsp+0x20] (0x10 bytes), req at [rsp+0x38],
      //   fn at [rsp+0x40], base scratch at [rsp+0x48].
      a.push(x86::rbx);
      a.push(x86::rsi);
      a.push(x86::rdi);
      a.push(x86::r12);
      a.push(x86::r13);
      a.push(x86::r14);
      a.push(x86::r15);
      a.sub(x86::rsp, asmjit::Imm(0x60));
      a.mov(x86::qword_ptr(x86::rsp, 0x38), x86::rcx);  // req
      a.lea(x86::rcx, x86::ptr(ntdll_label));
      detail::call_sibling(cc, find_module);
      a.test(x86::rax, x86::rax);
      auto fail = a.new_label();
      auto fail_status = a.new_label();
      a.je(fail_status);
      a.mov(x86::rcx, x86::rax);
      a.lea(x86::rdx, x86::ptr(func_label));
      detail::call_sibling(cc, get_proc);
      a.test(x86::rax, x86::rax);
      a.je(fail_status);
      a.mov(x86::qword_ptr(x86::rsp, 0x40), x86::rax);  // fn
      // Build UNICODE_STRING at [rsp+0x20]: Length = dwFlags*2 (wchar count
      // stored in dwFlags), MaximumLength = Length+2, Buffer = req->path.
      a.mov(x86::r12, x86::qword_ptr(x86::rsp, 0x38));  // req
      a.mov(x86::eax, x86::dword_ptr(x86::r12, 0x00));  // wchar count
      a.add(x86::eax, x86::eax);                        // bytes
      a.mov(x86::word_ptr(x86::rsp, 0x20), x86::ax);    // Length
      a.lea(x86::ecx, x86::ptr(x86::rax, 2));
      a.mov(x86::word_ptr(x86::rsp, 0x22), x86::cx);    // MaximumLength
      a.mov(x86::rax, x86::qword_ptr(x86::r12, 0x08));  // path
      a.mov(x86::qword_ptr(x86::rsp, 0x28), x86::rax);  // Buffer
      a.xor_(x86::ecx, x86::ecx);                       // SearchPath = NULL
      a.xor_(x86::edx, x86::edx);                       // DllCharacteristics = 0
      a.lea(x86::r8, x86::ptr(x86::rsp, 0x20));         // ModuleFileName
      a.lea(x86::r9, x86::ptr(x86::rsp, 0x48));         // &BaseAddress
      a.call(x86::qword_ptr(x86::rsp, 0x40));
      // Write NTSTATUS -> *status_slot (if non-NULL), base -> *result_slot.
      a.mov(x86::r12, x86::qword_ptr(x86::rsp, 0x38));  // req
      a.mov(x86::r13, x86::qword_ptr(x86::r12, 0x10));  // status_slot
      a.test(x86::r13, x86::r13);
      auto skip_status = a.new_label();
      a.je(skip_status);
      a.mov(x86::dword_ptr(x86::r13, 0), x86::eax);
      a.bind(skip_status);
      a.mov(x86::r14, x86::qword_ptr(x86::r12, 0x18));  // result_slot
      a.test(x86::r14, x86::r14);
      auto skip_result = a.new_label();
      a.je(skip_result);
      a.mov(x86::rax, x86::qword_ptr(x86::rsp, 0x48));
      a.mov(x86::qword_ptr(x86::r14, 0), x86::rax);
      a.bind(skip_result);
      a.add(x86::rsp, asmjit::Imm(0x60));
      a.pop(x86::r15);
      a.pop(x86::r14);
      a.pop(x86::r13);
      a.pop(x86::r12);
      a.pop(x86::rdi);
      a.pop(x86::rsi);
      a.pop(x86::rbx);
      a.ret();
      a.bind(fail_status);
      a.mov(x86::eax, asmjit::Imm(static_cast<std::int32_t>(0xC0000034)));  // STATUS_OBJECT_NAME_NOT_FOUND
      a.mov(x86::r12, x86::qword_ptr(x86::rsp, 0x38));
      a.mov(x86::r13, x86::qword_ptr(x86::r12, 0x10));
      a.test(x86::r13, x86::r13);
      auto skip_status2 = a.new_label();
      a.je(skip_status2);
      a.mov(x86::dword_ptr(x86::r13, 0), x86::eax);
      a.bind(skip_status2);
      a.xor_(x86::eax, x86::eax);
      a.add(x86::rsp, asmjit::Imm(0x60));
      a.pop(x86::r15);
      a.pop(x86::r14);
      a.pop(x86::r13);
      a.pop(x86::r12);
      a.pop(x86::rdi);
      a.pop(x86::rsi);
      a.pop(x86::rbx);
      a.ret();
      (void)fail;
    }
    else
    {
      // Frame: push ebp/mov; push ebx,esi,edi; sub esp,0x80.
      //   req at [ebp-0x14], fn at [ebp-0x18],
      //   UNICODE_STRING at [ebp-0x30] (Length@+0, MaxLength@+2, Buffer@+4
      //   = [ebp-0x2C] on x86; the x64 layout has Buffer at +8), base
      //   scratch at [ebp-0x20].
      // Locals start at ebp-0x10+ BELOW saved regs (-0x04/-0x08/-0x0C).
      a.push(x86::ebp);
      a.mov(x86::ebp, x86::esp);
      a.push(x86::ebx);
      a.push(x86::esi);
      a.push(x86::edi);
      a.sub(x86::esp, asmjit::Imm(0x80));
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, 8));  // req
      a.mov(x86::dword_ptr(x86::ebp, -0x14), x86::eax);
      a.lea(x86::eax, x86::ptr(ntdll_label));
      a.push(x86::eax);
      detail::call_sibling(cc, find_module);
      a.test(x86::eax, x86::eax);
      auto fail_status = a.new_label();
      a.je(fail_status);
      a.mov(x86::edi, x86::eax);  // ntdll base
      a.lea(x86::eax, x86::ptr(func_label));
      a.push(x86::eax);  // name (arg2)
      a.push(x86::edi);  // module (arg1)
      detail::call_sibling(cc, get_proc);
      a.test(x86::eax, x86::eax);
      a.je(fail_status);
      a.mov(x86::dword_ptr(x86::ebp, -0x18), x86::eax);  // fn
      // Build UNICODE_STRING at [ebp-0x30].
      a.mov(x86::ebx, x86::dword_ptr(x86::ebp, -0x14));  // req
      a.mov(x86::eax, x86::dword_ptr(x86::ebx, 0x00));   // wchar count
      a.add(x86::eax, x86::eax);                         // bytes
      a.mov(x86::word_ptr(x86::ebp, -0x30), x86::ax);    // Length
      a.lea(x86::ecx, x86::ptr(x86::eax, 2));
      a.mov(x86::word_ptr(x86::ebp, -0x2E), x86::cx);          // MaximumLength
      a.mov(x86::eax, x86::dword_ptr(x86::ebx, 0x08));         // path
      a.mov(x86::dword_ptr(x86::ebp, -0x2C), x86::eax);        // Buffer (+4 on x86)
      a.mov(x86::dword_ptr(x86::ebp, -0x20), asmjit::Imm(0));  // base = 0
      // Push args right-to-left: (&base, &str, chars, NULL); LdrLoadDll is
      // stdcall (callee cleans 16 bytes).
      a.lea(x86::eax, x86::ptr(x86::ebp, -0x20));
      a.push(x86::eax);  // arg4 = &BaseAddress
      a.lea(x86::eax, x86::ptr(x86::ebp, -0x30));
      a.push(x86::eax);                                    // arg3 = &str (on stack at [esp+8] after arg2/arg1)
      a.push(x86::eax);                                    // arg2 = &str (placeholder, zeroed below)
      a.push(x86::eax);                                    // arg1 = &str (placeholder, zeroed below)
      a.mov(x86::dword_ptr(x86::esp, 0), asmjit::Imm(0));  // arg1 = SearchPath = NULL
      a.mov(x86::dword_ptr(x86::esp, 4), asmjit::Imm(0));  // arg2 = DllCharacteristics = 0
      a.call(x86::dword_ptr(x86::ebp, -0x18));             // stdcall cleans 16 bytes
      a.mov(x86::ebx, x86::dword_ptr(x86::ebp, -0x14));    // req
      a.mov(x86::esi, x86::dword_ptr(x86::ebx, 0x0C));     // status_slot
      a.test(x86::esi, x86::esi);
      auto skip_status = a.new_label();
      a.je(skip_status);
      a.mov(x86::dword_ptr(x86::esi, 0), x86::eax);
      a.bind(skip_status);
      a.mov(x86::edi, x86::dword_ptr(x86::ebx, 0x10));  // result_slot
      a.test(x86::edi, x86::edi);
      auto skip_result = a.new_label();
      a.je(skip_result);
      a.mov(x86::eax, x86::dword_ptr(x86::ebp, -0x20));
      a.mov(x86::dword_ptr(x86::edi, 0), x86::eax);
      a.bind(skip_result);
      a.add(x86::esp, asmjit::Imm(0x80));
      a.pop(x86::edi);
      a.pop(x86::esi);
      a.pop(x86::ebx);
      a.pop(x86::ebp);
      a.ret(asmjit::Imm(4));
      a.bind(fail_status);
      a.mov(x86::eax, asmjit::Imm(static_cast<std::int32_t>(0xC0000034)));
      a.mov(x86::ebx, x86::dword_ptr(x86::ebp, -0x14));
      a.mov(x86::esi, x86::dword_ptr(x86::ebx, 0x0C));
      a.test(x86::esi, x86::esi);
      auto skip_status2 = a.new_label();
      a.je(skip_status2);
      a.mov(x86::dword_ptr(x86::esi, 0), x86::eax);
      a.bind(skip_status2);
      a.xor_(x86::eax, x86::eax);
      a.add(x86::esp, asmjit::Imm(0x80));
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
