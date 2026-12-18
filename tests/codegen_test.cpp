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
  if (!ok)
  {
    std::fprintf(stderr, "codegen_test FAILED\n");
    return 1;
  }
  std::fprintf(stdout, "codegen_test OK\n");
  return 0;
}
