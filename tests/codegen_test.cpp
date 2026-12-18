#include <cstdint>
#include <cstdio>
#include <vector>

#include <asmjit/core.h>
#include <asmjit/x86.h>

#include "vein/codegen/api_modules.hpp"
#include "vein/codegen/compiler.hpp"
#include "vein/codegen/resolver.hpp"
#include "vein/codegen/traits.hpp"

namespace
{

using TraitsX86 = vein::codegen::TraitsX86;
using TraitsX64 = vein::codegen::TraitsX64;

template <class Traits>
bool test_compile_resolver()
{
  vein::codegen::Compiler<Traits> cc;
  (void)cc.emit_module<vein::codegen::FindModuleByNameModule<Traits>>();
  (void)cc.emit_module<vein::codegen::FindExportModule<Traits>>();
  (void)cc.emit_module<vein::codegen::GetProcAddressModule<Traits>>();
  (void)cc.emit_module<vein::codegen::LoadLibraryModule<Traits>>();

  auto built = cc.finalize();
  if (!built)
  {
    std::fprintf(stderr, "  finalize failed: %s\n", built.error().message.c_str());
    return false;
  }
  if (built.value().code.empty())
    return false;
  if (!built.value().symbol_offset(vein::codegen::Symbol("FindModuleByName").value()))
    return false;
  if (!built.value().named_symbols.contains("GetProcAddress"))
    return false;
  return true;
}

bool test_embed_data()
{
  vein::codegen::Compiler<TraitsX64> cc;
  const char text[] = "kernel32.dll";
  auto label = cc.embed_data(text, sizeof(text));
  (void)label;
  auto& a = cc.assembler();
  a.ret();
  auto built = cc.finalize();
  if (!built)
    return false;
  // The embedded string must be present somewhere in the flattened image.
  bool found = false;
  const auto& bytes = built.value().code;
  if (bytes.size() >= sizeof(text))
  {
    for (std::size_t i = 0; i + sizeof(text) <= bytes.size(); ++i)
    {
      bool match = true;
      for (std::size_t j = 0; j < sizeof(text); ++j)
      {
        if (bytes[i + j] != static_cast<std::uint8_t>(text[j]))
        {
          match = false;
          break;
        }
      }
      if (match)
      {
        found = true;
        break;
      }
    }
  }
  return found;
}

bool test_cross_arch_from_both_hosts()
{
  // Whatever the host is, both target arches must compile.
  return test_compile_resolver<TraitsX86>() && test_compile_resolver<TraitsX64>();
}

bool test_traits()
{
  if (TraitsX86::pointer_size != 4 || TraitsX64::pointer_size != 8)
    return false;
  if (TraitsX86::teb_tid_offset != 0x24 || TraitsX64::teb_tid_offset != 0x48)
    return false;
  if (TraitsX86::teb_last_error_offset != 0x34 || TraitsX64::teb_last_error_offset != 0x68)
    return false;
  return true;
}


// --- in-process runtime probes (M4 regression) ------------------------------
// The resolver/API shellcode was only byte-checked until M4; executing it
// in-process catches RIP-relative/alignment bugs immediately.
#ifdef _WIN32
#include <Windows.h>
#include <cstring>
#include <string>
#include <vector>

namespace
{

template <class Traits>
bool probe_resolver_runtime()
{
  vein::codegen::Compiler<Traits> cc;
  (void)cc.emit_module<vein::codegen::FindModuleByNameModule<Traits>>();
  (void)cc.emit_module<vein::codegen::FindExportModule<Traits>>();
  (void)cc.emit_module<vein::codegen::GetProcAddressModule<Traits>>();
  (void)cc.emit_module<vein::codegen::LoadLibraryModule<Traits>>();

  constexpr std::size_t kAlloc = 0x10000;
  void* alloc = ::VirtualAlloc(nullptr, kAlloc, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
  if (!alloc)
    return false;
  struct Guard
  {
    void* p;
    ~Guard() { ::VirtualFree(p, 0, MEM_RELEASE); }
  } guard{alloc};

  auto built = cc.build_at_base(reinterpret_cast<std::uint64_t>(alloc));
  if (!built)
    return false;
  const auto& code = built.value().code;
  const auto& data = built.value().data;
  const std::size_t data_page = (code.size() + 0xFFF) & ~static_cast<std::size_t>(0xFFF);
  std::memcpy(alloc, code.data(), code.size());
  if (!data.empty())
    std::memcpy(static_cast<std::uint8_t*>(alloc) + data_page, data.data(), data.size());

  auto flat_of = [&](const char* name) -> std::uint32_t {
    const auto it = built.value().named_symbols.find(name);
    return it == built.value().named_symbols.end() ? 0xFFFFFFFFu : it->second;
  };
  auto addr_of = [&](const char* name) -> std::uint64_t {
    const std::uint32_t flat = flat_of(name);
    if (flat == 0xFFFFFFFFu)
      return 0;
    const std::size_t off = flat < code.size() ? flat : flat - code.size() + data_page;
    return reinterpret_cast<std::uint64_t>(alloc) + off;
  };

  if constexpr (!Traits::is_x64)
  {
    // Runtime probes run the HOST arch only (drawing on its own modules).
#if defined(_M_IX86)
    using FnFindModule = void*(__stdcall*)(const wchar_t*);
    using FnFindExport = void*(__stdcall*)(void*, const char*);
    using FnGetProc = void*(__stdcall*)(void*, const char*);
    using FnLoadLib = void*(__stdcall*)(const wchar_t*);
    auto find_module = reinterpret_cast<FnFindModule>(addr_of("FindModuleByName"));
    auto find_export = reinterpret_cast<FnFindExport>(addr_of("FindExport"));
    auto get_proc = reinterpret_cast<FnGetProc>(addr_of("GetProcAddress"));
    auto load_lib = reinterpret_cast<FnLoadLib>(addr_of("LoadLibraryW"));
    if (!find_module || !find_export || !get_proc || !load_lib)
      return false;
    const wchar_t kname[] = L"kernel32.dll";
    void* kernel = find_module(kname);
    std::fprintf(stderr, "FindModuleByName(kernel32.dll) = %p (real %p)\n", kernel,
                 static_cast<void*>(::GetModuleHandleW(L"kernel32.dll")));
    if (!kernel)
      return false;
    void* raw = find_export(kernel, "LoadLibraryW");
    std::fprintf(stderr, "FindExport(LoadLibraryW) = %p tagged=%d\n", raw,
                 raw && (reinterpret_cast<std::uintptr_t>(raw) & 0x80000000u) != 0);
    void* proc = get_proc(kernel, "LoadLibraryW");
    std::fprintf(stderr, "GetProcAddress(LoadLibraryW) = %p (real %p)\n", proc,
                 reinterpret_cast<void*>(&::LoadLibraryW));
    if (!proc)
      return false;
    void* mod = load_lib(L"kernel32.dll");
    std::fprintf(stderr, "LoadLibraryW(kernel32.dll) = %p\n", mod);
    return mod != nullptr;
#else
    return true;
#endif
  }
  else
  {
#if defined(_M_X64)
    using FnFindModule = void*(__fastcall*)(const wchar_t*);
    using FnFindExport = void*(__fastcall*)(void*, const char*);
    using FnGetProc = void*(__fastcall*)(void*, const char*);
    using FnLoadLib = void*(__fastcall*)(const wchar_t*);
    auto find_module = reinterpret_cast<FnFindModule>(addr_of("FindModuleByName"));
    auto find_export = reinterpret_cast<FnFindExport>(addr_of("FindExport"));
    auto get_proc = reinterpret_cast<FnGetProc>(addr_of("GetProcAddress"));
    auto load_lib = reinterpret_cast<FnLoadLib>(addr_of("LoadLibraryW"));
    if (!find_module || !find_export || !get_proc || !load_lib)
      return false;
    const wchar_t kname[] = L"kernel32.dll";
    void* kernel = find_module(kname);
    std::fprintf(stderr, "FindModuleByName(kernel32.dll) = %p (real %p)\n", kernel,
                 static_cast<void*>(::GetModuleHandleW(L"kernel32.dll")));
    if (!kernel)
      return false;
    void* raw = find_export(kernel, "LoadLibraryW");
    std::fprintf(stderr, "FindExport(LoadLibraryW) = %p tagged=%d\n", raw,
                 raw && (reinterpret_cast<std::uintptr_t>(raw) & 0x8000000000000000ull) != 0);
    void* proc = get_proc(kernel, "LoadLibraryW");
    std::fprintf(stderr, "GetProcAddress(LoadLibraryW) = %p (real %p)\n", proc,
                 reinterpret_cast<void*>(&::LoadLibraryW));
    if (!proc)
      return false;
    void* mod = load_lib(L"kernel32.dll");
    std::fprintf(stderr, "LoadLibraryW(kernel32.dll) = %p\n", mod);
    return mod != nullptr;
#else
    return true;
#endif
  }
}

bool test_resolver_runtime_probe()
{
#if defined(_M_X64)
  return probe_resolver_runtime<TraitsX64>();
#elif defined(_M_IX86)
  return probe_resolver_runtime<TraitsX86>();
#else
  return true;
#endif
}

}  // namespace
#endif

}  // namespace

int main()
{
  bool ok = true;
  auto run = [&ok](const char* name, bool (*fn)()) {
    const bool passed = fn();
    std::fprintf(stderr, "%s: %s\n", name, passed ? "PASS" : "FAIL");
    ok &= passed;
  };
  run("test_traits", &test_traits);
  run("test_cross_arch_from_both_hosts", &test_cross_arch_from_both_hosts);
  run("test_embed_data", &test_embed_data);
#ifdef _WIN32
  run("test_resolver_runtime_probe", &test_resolver_runtime_probe);
#endif
  if (!ok)
  {
    std::fprintf(stderr, "codegen_test FAILED\n");
    return 1;
  }
  std::fprintf(stdout, "codegen_test OK\n");
  return 0;
}
