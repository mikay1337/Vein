// Per-stage ManualMap test: each stage module is emitted on its own and
// executed in THIS process against a locally mapped copy of the fixture DLL,
// mirroring Injector/test/module_tests.cpp (one module at a time).
//
// The fixture is mapped at its preferred ImageBase, so no rebase fixups are
// needed and the file's TLS directory VAs are already valid. That keeps this
// test about the STAGES (import resolution, TLS, DllMain, cleanup, loader
// lock) and not about the host-side mapping code.
//
// Stages are standalone functions with the composed contract:
//   x64  std::uint64_t (*)(ManualMapRequest<TraitsX64>*)
//   x86  std::uint64_t (__stdcall*)(ManualMapRequest<TraitsX86>*)
// and return the image base on success, 0 on failure (status in the request).

#include <Windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <utility>

#include "vein/codegen/compiler.hpp"
#include "vein/codegen/manual_map_modules.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/codegen/traits.hpp"
#include "vein/pe/image.hpp"

namespace
{

int g_failures = 0;

void check(bool cond, const char* what)
{
  std::printf("  [%s] %s\n", cond ? "ok" : "FAIL", what);
  std::fflush(stdout);
  if (!cond)
    ++g_failures;
}

auto exe_dir() -> std::filesystem::path
{
  wchar_t buf[MAX_PATH];
  const DWORD len = ::GetModuleFileNameW(nullptr, buf, MAX_PATH);
  return len == 0 ? std::filesystem::path{} : std::filesystem::path(buf).parent_path();
}

// ---------------------------------------------------------------------------
// Fixture mapping (preferred base, headers + sections, RWX while the stages
// run). The test writes no data-directory fixups: base == ImageBase, so the
// on-disk absolute VAs in the TLS directory are already correct.
// ---------------------------------------------------------------------------
struct MappedFixture
{
  void* base{nullptr};
  std::uint64_t size{0};
  const vein::Image* image{nullptr};

  explicit MappedFixture(const vein::Image& img) : image(&img)
  {
    const auto preferred = img.image_base();
    base = ::VirtualAlloc(reinterpret_cast<void*>(preferred), img.size_of_image(),
                          MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (base == nullptr)
      return;  // preferred base occupied: the caller reports the failure
    size = img.size_of_image();
    auto* dst = static_cast<std::uint8_t*>(base);
    const auto bytes = img.bytes();
    const auto headers = img.size_of_headers() < bytes.size() ? img.size_of_headers() : bytes.size();
    std::memcpy(dst, bytes.data(), headers);
    for (const auto& section : img.sections())
    {
      const auto copy = section.raw_size < section.virtual_size ? section.raw_size : section.virtual_size;
      if (copy == 0 || section.raw_ptr + copy > bytes.size())
        continue;
      std::memcpy(dst + section.virtual_address, bytes.data() + section.raw_ptr, copy);
    }
  }

  ~MappedFixture()
  {
    if (base != nullptr)
      ::VirtualFree(base, 0, MEM_RELEASE);
  }

  MappedFixture(const MappedFixture&) = delete;
  auto operator=(const MappedFixture&) -> MappedFixture& = delete;
};

// Export lookup through the mapped image's own export directory (no loader).
auto mapped_export(void* base, const char* name) -> void*
{
  auto* p = static_cast<std::uint8_t*>(base);
  const auto e_lfanew = *reinterpret_cast<const std::uint32_t*>(p + 0x3C);
  const auto* opt = p + e_lfanew + 24;
  const auto magic = *reinterpret_cast<const std::uint16_t*>(opt);
  const unsigned dir_off = magic == 0x20B ? 112u : 96u;
  const auto* dirs = reinterpret_cast<const std::uint32_t*>(opt + dir_off);
  const auto export_rva = dirs[0];
  if (export_rva == 0)
    return nullptr;
  const auto* exp = p + export_rva;
  const auto num_names = *reinterpret_cast<const std::uint32_t*>(exp + 24);
  const auto funcs = *reinterpret_cast<const std::uint32_t*>(exp + 28);
  const auto names = *reinterpret_cast<const std::uint32_t*>(exp + 32);
  const auto ords = *reinterpret_cast<const std::uint32_t*>(exp + 36);
  for (std::uint32_t i = 0; i < num_names; ++i)
  {
    const auto* entry = reinterpret_cast<const char*>(p + *reinterpret_cast<const std::uint32_t*>(
                                                               p + names + i * 4));
    if (std::strcmp(entry, name) == 0)
    {
      const auto ord = *reinterpret_cast<const std::uint16_t*>(p + ords + i * 2);
      const auto rva = *reinterpret_cast<const std::uint32_t*>(p + funcs + ord * 4);
      return p + rva;
    }
  }
  return nullptr;
}

// ---------------------------------------------------------------------------
// Stage shellcode: emitted into an RXW page and addressed by module symbol.
// ---------------------------------------------------------------------------
struct StageCode
{
  void* mem{nullptr};
  vein::codegen::BuiltShellcode built{};

  ~StageCode()
  {
    if (mem != nullptr)
      ::VirtualFree(mem, 0, MEM_RELEASE);
  }

  StageCode(const StageCode&) = delete;
  auto operator=(const StageCode&) -> StageCode& = delete;
  StageCode() = default;
  StageCode(StageCode&& other) noexcept : mem(other.mem), built(std::move(other.built)) { other.mem = nullptr; }
  auto operator=(StageCode&& other) noexcept -> StageCode&
  {
    if (this != &other)
    {
      if (mem != nullptr)
        ::VirtualFree(mem, 0, MEM_RELEASE);
      mem = other.mem;
      built = std::move(other.built);
      other.mem = nullptr;
    }
    return *this;
  }

  auto addr_of(std::string_view name) const -> std::uint64_t
  {
    const auto it = built.named_symbols.find(std::string(name));
    if (it == built.named_symbols.end())
      return 0;
    const std::uint32_t flat = it->second;
    const std::size_t data_page = (built.code.size() + 0xFFF) & ~static_cast<std::size_t>(0xFFF);
    const std::size_t off = flat < built.code.size() ? flat : flat - built.code.size() + data_page;
    return reinterpret_cast<std::uint64_t>(mem) + off;
  }
};

template <class Traits, class... Modules>
auto build_stages() -> StageCode
{
  StageCode code{};
  vein::codegen::Compiler<Traits> cc;
  ((void)cc.template emit_module<Modules>(), ...);
  constexpr std::size_t kAlloc = 0x40000;
  code.mem = ::VirtualAlloc(nullptr, kAlloc, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
  if (code.mem == nullptr)
    return code;
  auto built = cc.build_at_base(reinterpret_cast<std::uint64_t>(code.mem));
  if (!built)
  {
    std::fprintf(stderr, "  build failed: %s\n", built.error().message.c_str());
    return code;
  }
  code.built = std::move(built.value());
  const std::size_t data_page = (code.built.code.size() + 0xFFF) & ~static_cast<std::size_t>(0xFFF);
  std::memcpy(code.mem, code.built.code.data(), code.built.code.size());
  if (!code.built.data.empty())
    std::memcpy(static_cast<std::uint8_t*>(code.mem) + data_page, code.built.data.data(),
                code.built.data.size());
  return code;
}

// Isolated execution context: stage record + NTSTATUS, written in-target.
struct ProbeContext
{
  std::uint8_t raw[0x100]{};
  auto stage() const -> std::uint32_t { return *reinterpret_cast<const std::uint32_t*>(raw + 0x0C); }
};

template <class Traits>
struct StageRequest
{
  vein::codegen::ManualMapRequest<Traits> req{};
  ProbeContext context{};
  std::uint64_t dllmain_result{0};
  std::uint32_t status{0};
};

template <class Traits>
void fill_request(StageRequest<Traits>& state, const MappedFixture& mapped, const vein::Image& image,
                  std::uint32_t option_bits)
{
  using Ptr = typename Traits::Ptr;
  auto& req = state.req;
  req.image_base = static_cast<Ptr>(reinterpret_cast<std::uintptr_t>(mapped.base));
  req.image_size = image.size_of_image();
  req.import_rva = image.directory(1).rva;
  req.import_size = image.directory(1).size;
  req.delay_rva = image.directory(13).rva;
  req.delay_size = image.directory(13).size;
  req.exception_rva = image.directory(3).rva;
  req.exception_size = image.directory(3).size;
  req.tls_rva = image.directory(9).rva;
  req.tls_size = image.directory(9).size;
  req.entry_rva_or_abs = image.entry_point_rva();
  req.reserved = static_cast<Ptr>(0x5EED1234);
  req.context_ptr = static_cast<Ptr>(reinterpret_cast<std::uintptr_t>(&state.context));
  req.dllmain_result = static_cast<Ptr>(reinterpret_cast<std::uintptr_t>(&state.dllmain_result));
  req.status_slot = static_cast<Ptr>(reinterpret_cast<std::uintptr_t>(&state.status));
  req.option_bits = option_bits;
}

}  // namespace

int main()
{
  std::printf("vein mm_module_test\n");
#if defined(_M_X64)
  using Traits = vein::codegen::TraitsX64;
  using StageFn = std::uintptr_t (*)(vein::codegen::ManualMapRequest<Traits>*);
  constexpr const char* kFixture = "vein_fixture_native.dll";
#elif defined(_M_IX86)
  using Traits = vein::codegen::TraitsX86;
  using StageFn = std::uintptr_t(__stdcall*)(vein::codegen::ManualMapRequest<Traits>*);
  constexpr const char* kFixture = "vein_fixture_native.dll";
#else
  std::printf("  [skip] unsupported host arch\n");
  return 0;
#endif

#if defined(_M_X64) || defined(_M_IX86)
  const auto path = exe_dir() / kFixture;
  auto loaded = vein::Image::load_file(path);
  if (!loaded)
  {
    std::printf("  [FAIL] load fixture %s\n", path.string().c_str());
    return 1;
  }
  const auto& image = loaded.value();

  // ---- LoaderLock (standalone) -------------------------------------------
  {
    std::printf("LoaderLock\n");
    auto code = build_stages<Traits, vein::codegen::MmLoaderLockModule<Traits>>();
    check(code.mem != nullptr && !code.built.code.empty(), "stage emitted");
    auto fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::LoaderLock"));
    check(fn != nullptr, "symbol exported");

    MappedFixture mapped(image);
    if (!mapped.base)
    {
      std::printf("  [FAIL] fixture preferred base unavailable\n");
      ++g_failures;
    }
    else
    {
      StageRequest<Traits> state{};
      fill_request(state, mapped, image, 0);
      const auto result = fn(&state.req);
      check(result != 0, "returns image base (lock gated off)");
      check(state.req.loader_lock_held == 0, "no lock held when option clear");

      // With the option set the stage must hold the lock; release it through
      // the function the stage published in the request.
      StageRequest<Traits> locked{};
      fill_request(locked, mapped, image, 1u << 20);
      const auto locked_result = fn(&locked.req);
      check(locked_result != 0, "returns image base (lock enabled)");
      check(locked.req.loader_lock_held != 0, "lock held");
      check(locked.req.loader_lock_cookie != 0, "cookie published");
      check(locked.req.loader_unlock_fn != 0, "unlock fn published");
      if (locked.req.loader_unlock_fn != 0)
      {
        using FnUnlock = std::uint32_t(__stdcall*)(std::uint32_t, std::uintptr_t);
        auto unlock = reinterpret_cast<FnUnlock>(locked.req.loader_unlock_fn);
        (void)unlock(0, static_cast<std::uintptr_t>(locked.req.loader_lock_cookie));
      }
    }
  }

  // ---- Imports (standalone) ---------------------------------------------
  {
    std::printf("Imports\n");
    auto code = build_stages<Traits, vein::codegen::MmImportsModule<Traits>>();
    auto fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::Imports"));
    MappedFixture mapped(image);
    if (code.mem == nullptr || fn == nullptr || !mapped.base)
    {
      check(false, "imports stage available");
      ++g_failures;
    }
    else
    {
      StageRequest<Traits> state{};
      fill_request(state, mapped, image, 0);
      const auto result = fn(&state.req);
      check(result != 0, "imports resolved");
      if (result == 0)
        std::printf("  status=0x%08X stage=%u\n", state.status, state.context.stage());
      using FnU32 = std::uint32_t(__stdcall*)();
      auto magic = reinterpret_cast<FnU32>(mapped_export(mapped.base, "magic_value"));
      check(magic != nullptr && magic() == 0x4D414749u, "imported/exported code runs");
    }
  }

  // ---- Exception (standalone) -------------------------------------------
  {
    std::printf("Exception\n");
    auto code = build_stages<Traits, vein::codegen::MmExceptionModule<Traits>>();
    auto fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::Exception"));
    MappedFixture mapped(image);
    if (code.mem == nullptr || fn == nullptr || !mapped.base)
    {
      check(false, "exception stage available");
      ++g_failures;
    }
    else
    {
      StageRequest<Traits> state{};
      fill_request(state, mapped, image, 0);
      const auto result = fn(&state.req);
      check(result != 0, "function table registered");
      if (result == 0)
        std::printf("  status=0x%08X stage=%u\n", state.status, state.context.stage());
    }
  }

  // ---- TLS (standalone, manual fallback path) ---------------------------
  {
    std::printf("Tls (manual fallback)\n");
    auto code = build_stages<Traits, vein::codegen::MmTlsModule<Traits>>();
    auto fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::Tls"));
    MappedFixture mapped(image);
    if (code.mem == nullptr || fn == nullptr || !mapped.base)
    {
      check(false, "tls stage available");
      ++g_failures;
    }
    else
    {
      StageRequest<Traits> state{};
      fill_request(state, mapped, image, 0);
      // loader_entry stays 0 -> the stage must take the manual path.
      const auto result = fn(&state.req);
      check(result != 0, "manual TLS installed");
      if (result != 0)
      {
        check(state.req.tls_block != 0, "block published");
        using FnU32 = std::uint32_t(__stdcall*)();
        auto cb_ran = reinterpret_cast<FnU32>(mapped_export(mapped.base, "tls_cb_ran_value"));
        check(cb_ran != nullptr && cb_ran() == 1u, "TLS callback ran");
        auto slot = reinterpret_cast<FnU32>(mapped_export(mapped.base, "thread_local_value"));
        check(slot != nullptr && slot() == 0x11223344u, "TLS template copied per thread");

        // ---- TLS cleanup (standalone) ------------------------------------
        auto cleanup_code = build_stages<Traits, vein::codegen::MmTlsCleanupModule<Traits>>();
        auto cleanup = reinterpret_cast<StageFn>(cleanup_code.addr_of("ManualMap::TlsCleanup"));
        check(cleanup != nullptr, "cleanup stage emitted");
        if (cleanup != nullptr)
        {
          const auto cleanup_result = cleanup(&state.req);
          check(cleanup_result != 0, "cleanup returns image base");
          check(state.req.tls_block == 0, "block cleared from the request");
          check(state.context.stage() == vein::codegen::k_stage_done, "done stage recorded");
        }
      }
      else
      {
        std::printf("  status=0x%08X stage=%u\n", state.status, state.context.stage());
      }
    }
  }

  // ---- DllMain (standalone) --------------------------------------------
  {
    std::printf("DllMain\n");
    // DllMain of an MSVC DLL enters _DllMainCRTStartup, which calls imported
    // CRT/kernel32 functions, so the imports stage must run first on the same
    // mapped copy (otherwise its IAT still holds unresolved name RVAs).
    auto code = build_stages<Traits, vein::codegen::MmImportsModule<Traits>,
                             vein::codegen::MmDllMainModule<Traits>>();
    auto imports_fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::Imports"));
    auto fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::DllMain"));
    MappedFixture mapped(image);
    if (code.mem == nullptr || imports_fn == nullptr || fn == nullptr || !mapped.base)
    {
      check(false, "dllmain stage available");
      ++g_failures;
    }
    else
    {
      StageRequest<Traits> state{};
      fill_request(state, mapped, image, 0);
      const auto imports_result = imports_fn(&state.req);
      check(imports_result != 0, "dllmain prerequisites: imports resolved");
      if (imports_result == 0)
        std::printf("  status=0x%08X stage=%u\n", state.status, state.context.stage());
      const auto result = fn(&state.req);
      check(result != 0, "DllMain returned TRUE");
      check(state.dllmain_result != 0, "BOOL written through the result slot");
      using FnU32 = std::uint32_t(__stdcall*)();
      auto tag = reinterpret_cast<FnU32>(mapped_export(mapped.base, "dllmain_tag_value"));
      check(tag != nullptr && tag() == 0xD11A11u, "DllMain ran");
      using FnPtr = std::uintptr_t(__stdcall*)();
      auto reserved = reinterpret_cast<FnPtr>(mapped_export(mapped.base, "dllmain_reserved_value"));
      check(reserved != nullptr && reserved() == 0x5EED1234u, "userdata reached lpReserved");
    }
  }

  // ---- Composed pipeline ------------------------------------------------
  {
    std::printf("ManualMap (composed)\n");
    auto code = build_stages<Traits, vein::codegen::ManualMapModule<Traits>>();
    auto fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap"));
    MappedFixture mapped(image);
    if (code.mem == nullptr || fn == nullptr || !mapped.base)
    {
      check(false, "composed entry available");
      ++g_failures;
    }
    else
    {
      StageRequest<Traits> state{};
      fill_request(state, mapped, image, 0);  // loader lock gated off
      const auto result = fn(&state.req);
      check(result == reinterpret_cast<std::uintptr_t>(mapped.base), "composed pipeline returns image base");
      if (result != reinterpret_cast<std::uintptr_t>(mapped.base))
        std::printf("  result=0x%llX base=0x%llX\n", static_cast<unsigned long long>(result),
                    static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(mapped.base)));
      if (result == 0)
        std::printf("  status=0x%08X stage=%u\n", state.status, state.context.stage());
      using FnU32 = std::uint32_t(__stdcall*)();
      auto tag = reinterpret_cast<FnU32>(mapped_export(mapped.base, "dllmain_tag_value"));
      check(tag != nullptr && tag() == 0xD11A11u, "composed: DllMain ran");
      auto cb = reinterpret_cast<FnU32>(mapped_export(mapped.base, "tls_cb_ran_value"));
      check(cb != nullptr && cb() == 1u, "composed: TLS callback ran");
      check(state.req.tls_block == 0, "composed: manual TLS block released");
      check(state.context.stage() == vein::codegen::k_stage_done, "composed: done stage");
    }
  }

  // ---- Composed pipeline under the loader lock --------------------------
  {
    std::printf("ManualMap (composed, loader lock)\n");
    auto code = build_stages<Traits, vein::codegen::ManualMapModule<Traits>>();
    auto fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap"));
    MappedFixture mapped(image);
    if (code.mem == nullptr || fn == nullptr || !mapped.base)
    {
      check(false, "composed entry available");
      ++g_failures;
    }
    else
    {
      StageRequest<Traits> state{};
      fill_request(state, mapped, image, 1u << 20);
      const auto result = fn(&state.req);
      check(result != 0, "pipeline succeeds under the lock");
      if (result == 0)
        std::printf("  status=0x%08X stage=%u\n", state.status, state.context.stage());
      // The composed pipeline releases the lock in the final stage epilogue
      // (success path) and clears the held flag.
      check(state.req.loader_lock_held == 0, "lock released and flag cleared");
      check(state.req.loader_unlock_fn != 0, "unlock fn published");
    }
  }
#endif

  std::printf(g_failures == 0 ? "all stage checks passed\n" : "%d check(s) failed\n", g_failures);
  return g_failures == 0 ? 0 : 1;
}
