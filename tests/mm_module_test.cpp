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

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <print>
#include <string>
#include <string_view>
#include <utility>

#include "vein/codegen/compiler.hpp"
#include "vein/codegen/manual_map_modules.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/codegen/mm_module/release_tls_module.hpp"
#include "vein/codegen/mm_module/unload_module.hpp"
#include "vein/codegen/traits.hpp"
#include "vein/loadedr/ntdll_symbols.hpp"
#include "vein/pe/image.hpp"
#include "vein/process/memory.hpp"
#include "vein/process/process.hpp"

namespace
{

int g_failures = 0;

void check(bool cond, const char* what)
{
  std::println("  [{}] {}", cond ? "ok" : "FAIL", what);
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
    base = ::VirtualAlloc(reinterpret_cast<void*>(preferred), static_cast<SIZE_T>(img.size_of_image()),
                          MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (base == nullptr)
      return;  // preferred base occupied: the caller reports the failure
    size = static_cast<std::size_t>(img.size_of_image());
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
    const auto* entry = reinterpret_cast<const char*>(p + *reinterpret_cast<const std::uint32_t*>(p + names + i * 4));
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
  StageCode(StageCode&& other) noexcept : mem(other.mem), built(std::move(other.built))
  {
    other.mem = nullptr;
  }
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
    std::println(stderr, "  build failed: {}", built.error().message);
    return code;
  }
  code.built = std::move(built.value());
  const std::size_t data_page = (code.built.code.size() + 0xFFF) & ~static_cast<std::size_t>(0xFFF);
  std::memcpy(code.mem, code.built.code.data(), code.built.code.size());
  if (!code.built.data.empty())
    std::memcpy(static_cast<std::uint8_t*>(code.mem) + data_page, code.built.data.data(), code.built.data.size());
  return code;
}

// Isolated execution context: stage record + NTSTATUS, written in-target.
struct ProbeContext
{
  std::uint8_t raw[0x100]{};
  auto stage() const -> std::uint32_t
  {
    return *reinterpret_cast<const std::uint32_t*>(raw + 0x0C);
  }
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

// Current thread's TEB ThreadLocalStoragePointer array (the pointer itself).
template <class Traits>
auto tls_slot_array() -> void**
{
#if defined(_M_X64)
  auto* teb = reinterpret_cast<std::uint8_t*>(__readgsqword(0x30));
#else
  auto* teb = reinterpret_cast<std::uint8_t*>(__readfsdword(0x18));
#endif
  return *reinterpret_cast<void***>(teb + Traits::teb_tls_pointer_offset);
}

template <class Traits>
auto set_tls_slot_array(void** array) -> void
{
#if defined(_M_X64)
  auto* teb = reinterpret_cast<std::uint8_t*>(__readgsqword(0x30));
#else
  auto* teb = reinterpret_cast<std::uint8_t*>(__readfsdword(0x18));
#endif
  *reinterpret_cast<void***>(teb + Traits::teb_tls_pointer_offset) = array;
}

// Busy blocks of the process heap: the P1-1 contract is that a failed manual
// TLS install leaves the heap exactly as it was (no leaked block).
struct HeapUsage
{
  std::size_t blocks{0};
  std::size_t bytes{0};
};

auto heap_usage() -> HeapUsage
{
  HeapUsage usage{};
  const HANDLE heap = ::GetProcessHeap();
  if (heap == nullptr || !::HeapLock(heap))
    return usage;
  PROCESS_HEAP_ENTRY entry{};
  while (::HeapWalk(heap, &entry))
  {
    if ((entry.wFlags & PROCESS_HEAP_ENTRY_BUSY) != 0)
    {
      ++usage.blocks;
      usage.bytes += entry.cbData;
    }
  }
  ::HeapUnlock(heap);
  return usage;
}

// C1 (P0-2): rewrite the mapped TLS directory's raw-data size and
// SizeOfZeroFill. The manual path copies only the raw template, so the
// zero-fill part must come from the allocation; with HeapAlloc flags 0 it holds
// whatever the heap last stored.
template <class Traits>
void force_tls_zero_fill(void* base, const vein::Image& image, std::size_t template_bytes, std::size_t zero_fill_bytes)
{
  auto* dir = static_cast<std::uint8_t*>(base) + image.directory(9).rva;
  if constexpr (Traits::is_x64)
  {
    *reinterpret_cast<std::uint64_t*>(dir + 0x08) = *reinterpret_cast<std::uint64_t*>(dir + 0x00) + template_bytes;
    *reinterpret_cast<std::uint32_t*>(dir + 0x20) = static_cast<std::uint32_t>(zero_fill_bytes);
  }
  else
  {
    *reinterpret_cast<std::uint32_t*>(dir + 0x04) =
        *reinterpret_cast<std::uint32_t*>(dir + 0x00) + static_cast<std::uint32_t>(template_bytes);
    *reinterpret_cast<std::uint32_t*>(dir + 0x10) = static_cast<std::uint32_t>(zero_fill_bytes);
  }
}

template <class Traits>
auto tls_zero_fill_size(void* base, const vein::Image& image) -> std::uint32_t
{
  auto* dir = static_cast<std::uint8_t*>(base) + image.directory(9).rva;
  return *reinterpret_cast<const std::uint32_t*>(dir + (Traits::is_x64 ? 0x20 : 0x10));
}

template <class Traits>
auto tls_template_size(void* base, const vein::Image& image) -> std::size_t
{
  auto* dir = static_cast<std::uint8_t*>(base) + image.directory(9).rva;
  if constexpr (Traits::is_x64)
    return static_cast<std::size_t>(*reinterpret_cast<std::uint64_t*>(dir + 0x08) -
                                    *reinterpret_cast<std::uint64_t*>(dir + 0x00));
  else
    return static_cast<std::size_t>(*reinterpret_cast<std::uint32_t*>(dir + 0x04) -
                                    *reinterpret_cast<std::uint32_t*>(dir + 0x00));
}

// Is `pc` covered by a RUNTIME_FUNCTION table registered in THIS process?
// x64 only: the x86 loader has no dynamic function table.
auto lookup_function_entry(std::uintptr_t pc) -> bool
{
#if defined(_M_X64)
  DWORD64 table_base = 0;
  return ::RtlLookupFunctionEntry(pc, &table_base, nullptr) != nullptr;
#else
  (void)pc;
  return false;
#endif
}

// C3: walks the target's LdrpTlsList (node count) so a rollback can be proven
// to return the loader list to its baseline. `head` is the &LdrpTlsList the
// PDB resolver produced; nodes are linked by Flink/Blink at +0.
auto tls_node_count(std::uintptr_t head) -> int
{
  if (head == 0)
    return -1;
  const auto* entry = reinterpret_cast<const std::uintptr_t*>(head);
  std::uintptr_t node = entry[0];  // Flink
  int count = 0;
  while (node != head && count < 4096)
  {
    ++count;
    node = *reinterpret_cast<const std::uintptr_t*>(node);
  }
  return count;
}

// Resolves the loader-owned TLS symbols for THIS process (handler + list head
// + releaser) and reports whether the shared rollback gate is ready.
struct LoaderSymbols
{
  bool handler_pair{false};
  bool rollback{false};
  std::uintptr_t ntdll_base{0};
  std::uint64_t ntdll_size{0};
  std::uintptr_t handle_tls{0};
  std::uintptr_t tls_list{0};
  std::uintptr_t release_tls{0};
  std::uint64_t release_prologue{0};
};

auto resolve_loader_symbols() -> LoaderSymbols
{
  LoaderSymbols out{};
  auto process = vein::Process::open(::GetCurrentProcessId());
  if (!process)
    return out;
  vein::RemoteMemory mem(process.value());
  out.ntdll_base = reinterpret_cast<std::uintptr_t>(::GetModuleHandleW(L"ntdll.dll"));
  if (out.ntdll_base == 0)
    return out;
  const auto* dos = reinterpret_cast<const std::uint8_t*>(out.ntdll_base);
  const auto e_lfanew = *reinterpret_cast<const std::uint32_t*>(dos + 0x3C);
  out.ntdll_size = *reinterpret_cast<const std::uint32_t*>(dos + e_lfanew + 24 + 0x38);
  const auto sym = vein::loadedr::resolve_ntdll_tls_symbols(process.value(), mem, out.ntdll_base, out.ntdll_size);
  out.handler_pair = sym.handle_tls_rva != 0 && sym.tls_list_rva != 0;
  out.rollback = vein::loadedr::loader_tls_gate_ready(sym, out.ntdll_size);
  if (out.handler_pair)
  {
    out.handle_tls = out.ntdll_base + sym.handle_tls_rva;
    out.tls_list = out.ntdll_base + sym.tls_list_rva;
  }
  if (out.rollback)
  {
    out.release_tls = out.ntdll_base + sym.release_tls_rva;
    out.release_prologue = sym.release_prologue;
  }
  return out;
}

// Dirty the front-end heap with a recognisable pattern in the size class the
// TLS block uses, so a missing zero-fill cannot pass by accident on fresh heap.
void dirty_heap(std::size_t bytes)
{
  const HANDLE heap = ::GetProcessHeap();
  if (heap == nullptr)
    return;
  for (int i = 0; i < 8; ++i)
  {
    auto* p = static_cast<std::uint8_t*>(::HeapAlloc(heap, 0, bytes));
    if (p == nullptr)
      return;
    std::memset(p, 0xCD, bytes);
    ::HeapFree(heap, 0, p);
  }
}

}  // namespace

int main()
{
  std::println("vein mm_module_test");
#if defined(_M_X64)
  using Traits = vein::codegen::TraitsX64;
  using StageFn = std::uintptr_t (*)(vein::codegen::ManualMapRequest<Traits>*);
  constexpr const char* kFixture = "vein_fixture_native.dll";
#elif defined(_M_IX86)
  using Traits = vein::codegen::TraitsX86;
  using StageFn = std::uintptr_t(__stdcall*)(vein::codegen::ManualMapRequest<Traits>*);
  constexpr const char* kFixture = "vein_fixture_native.dll";
#else
  std::println("  [skip] unsupported host arch");
  return 0;
#endif

#if defined(_M_X64) || defined(_M_IX86)
  const auto path = exe_dir() / kFixture;
  auto loaded = vein::Image::load_file(path);
  if (!loaded)
  {
    std::println("  [FAIL] load fixture {}", path.string());
    return 1;
  }
  const auto& image = loaded.value();

  // ---- LoaderLock (standalone) -------------------------------------------
  {
    std::println("LoaderLock");
    auto code = build_stages<Traits, vein::codegen::MmLoaderLockModule<Traits>>();
    check(code.mem != nullptr && !code.built.code.empty(), "stage emitted");
    auto fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::LoaderLock"));
    check(fn != nullptr, "symbol exported");

    MappedFixture mapped(image);
    if (!mapped.base)
    {
      std::println("  [FAIL] fixture preferred base unavailable");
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
    std::println("Imports");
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
        std::println("  status=0x{:08X} stage={}", state.status, state.context.stage());
      using FnU32 = std::uint32_t(__stdcall*)();
      auto magic = reinterpret_cast<FnU32>(mapped_export(mapped.base, "magic_value"));
      check(magic != nullptr && magic() == 0x4D414749u, "imported/exported code runs");
    }
  }

  // ---- Exception (standalone) -------------------------------------------
  {
    std::println("Exception");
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
        std::println("  status=0x{:08X} stage={}", state.status, state.context.stage());
    }
  }

  // ---- Imports + Exception + Unload (C4 / P1-2) --------------------------
  // The fail fixture imports version.dll, a module the test process does not
  // normally have loaded: the Imports stage must LoadLibraryW it, the Exception
  // stage registers the x64 function table, and the unload stage must undo
  // both (FreeLibrary + RtlDeleteFunctionTable), returning the process to its
  // baseline. A pre-loaded version.dll must keep its reference (never freed).
  {
    std::println("Imports/Exception unload");
    auto fail_loaded = vein::Image::load_file(exe_dir() / "vein_fixture_fail.dll");
    check(fail_loaded.success(), "fail fixture loads");
    if (fail_loaded)
    {
      const auto& fail_image = fail_loaded.value();
      auto code = build_stages<Traits, vein::codegen::MmImportsModule<Traits>, vein::codegen::MmExceptionModule<Traits>,
                               vein::codegen::MmUnloadModule<Traits>>();
      auto imports_fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::Imports"));
      auto exc_fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::Exception"));
      auto unload_fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::Unload"));
      MappedFixture mapped(fail_image);
      if (code.mem == nullptr || imports_fn == nullptr || exc_fn == nullptr || unload_fn == nullptr || !mapped.base)
      {
        check(false, "imports/exception/unload stages available");
        ++g_failures;
      }
      else
      {
        const bool version_loaded = ::GetModuleHandleW(L"version.dll") != nullptr;
        vein::codegen::ManualMapUnloadState unload{};
        StageRequest<Traits> state{};
        fill_request(state, mapped, fail_image, 0);
        state.req.import_rollback_slot = static_cast<typename Traits::Ptr>(reinterpret_cast<std::uintptr_t>(&unload));

        const auto imports_result = imports_fn(&state.req);
        check(imports_result != 0, "imports stage resolves the fixture");
        if (imports_result == 0)
          std::println("  status=0x{:08X} stage={}", state.status, state.context.stage());
        check(::GetModuleHandleW(L"version.dll") != nullptr, "version.dll loaded by the imports stage");
        if (!version_loaded)
          check(unload.import_count >= 1, "module loaded by this run is recorded");
        else
          check(unload.import_count == 0, "pre-loaded module is not recorded (no refcount steal)");

        // Probe the first RUNTIME_FUNCTION of the mapped image: the entry point
        // may be a leaf function without unwind info, but every table entry is
        // covered by RtlLookupFunctionEntry once the table is registered.
        std::uintptr_t probe_pc = 0;
        const auto exc_dir = fail_image.directory(3);
        if (exc_dir.valid() && exc_dir.size >= sizeof(std::uint32_t))
          probe_pc = reinterpret_cast<std::uintptr_t>(mapped.base) +
                     *reinterpret_cast<const std::uint32_t*>(static_cast<std::uint8_t*>(mapped.base) + exc_dir.rva);

        const auto exc_result = exc_fn(&state.req);
        check(exc_result != 0, "exception stage registers the table");
        if constexpr (Traits::is_x64)
        {
          check(probe_pc != 0, "mapped image has a function table entry");
          check(lookup_function_entry(probe_pc), "exception table registered in the process");
          check(unload.exception_added == 1, "exception registration recorded");
        }

        const auto unload_result = unload_fn(&state.req);
        check(unload_result == 1, "unload stage succeeds");
        check(unload.status == 0, "unload NTSTATUS is success");
        check(unload.import_count == 0, "recorded modules consumed");
        check(unload.exception_added == 0, "exception registration consumed");
        if (!version_loaded)
          check(::GetModuleHandleW(L"version.dll") == nullptr, "version.dll freed again");
        else
          check(::GetModuleHandleW(L"version.dll") != nullptr, "pre-loaded module kept");
        if constexpr (Traits::is_x64)
          check(!lookup_function_entry(probe_pc), "exception table removed");

        // Bookkeeping is consumed in place: a second run is a no-op success.
        check(unload_fn(&state.req) == 1, "second unload run is a no-op success");
      }
    }

    // ---- Unload keeps failing FreeLibrary entries (audit follow-up #3) ---
    // A failed FreeLibrary must not drop the HMODULE from the bookkeeping block:
    // the count is decremented only after the call succeeds, so a retry with a
    // valid handle still sees and unloads the module.
    {
      std::println("Unload failure keeps bookkeeping");
      auto code = build_stages<Traits, vein::codegen::MmUnloadModule<Traits>>();
      auto unload_fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::Unload"));
      check(code.mem != nullptr && unload_fn != nullptr, "unload stage available");
      if (code.mem != nullptr && unload_fn != nullptr)
      {
        vein::codegen::ManualMapUnloadState unload{};
        unload.import_count = 1;
        // An invalid HMODULE makes FreeLibrary fail without touching the loader.
        unload.imports[0] = 0xDEADull;
        StageRequest<Traits> state{};
        state.req.import_rollback_slot = static_cast<typename Traits::Ptr>(reinterpret_cast<std::uintptr_t>(&unload));

        const auto failed = unload_fn(&state.req);
        check(failed == 0, "unload fails for an invalid HMODULE");
        check(unload.status != 0, "unload publishes a failure NTSTATUS");
        check(unload.import_count == 1, "failed FreeLibrary keeps the entry for a retry");
        check(unload.imports[0] == 0xDEADull, "failed FreeLibrary leaves the recorded handle intact");

        const HMODULE retry_module = ::LoadLibraryW(L"version.dll");
        check(retry_module != nullptr, "version.dll loads for the retry");
        if (retry_module != nullptr)
        {
          unload.imports[0] = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(retry_module));
          const auto retried = unload_fn(&state.req);
          check(retried == 1, "retry with a valid HMODULE succeeds");
          check(unload.import_count == 0, "successful FreeLibrary consumes the entry");
        }
      }
    }
  }

  // ---- TLS (standalone, manual fallback path) ---------------------------
  {
    std::println("Tls (manual fallback)");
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
        std::println("  status=0x{:08X} stage={}", state.status, state.context.stage());
      }
    }
  }

  // ---- Loader-owned TLS + rollback (C3) ---------------------------------
  // The dummy LDR_DATA_TABLE_ENTRY only needs DllBase; the loader node is
  // created by LdrpHandleTlsData and must be removed again by the gated
  // LdrpReleaseTlsEntry, returning LdrpTlsList to its baseline count.
  {
    std::println("Tls (loader-owned) + rollback");
    const auto loader = resolve_loader_symbols();
    if (!loader.handler_pair || !loader.rollback)
    {
      std::println("  [skip] loader symbols unavailable in this build");
    }
    else
    {
      auto code = build_stages<Traits, vein::codegen::MmTlsModule<Traits>, vein::codegen::MmReleaseTlsModule<Traits>>();
      auto tls_fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::Tls"));
      auto rel_fn = reinterpret_cast<StageFn>(code.addr_of("ManualMap::ReleaseTls"));
      MappedFixture mapped(image);
      if (code.mem == nullptr || tls_fn == nullptr || rel_fn == nullptr || !mapped.base)
      {
        check(false, "loader tls + release stages available");
        ++g_failures;
      }
      else
      {
        constexpr std::size_t kDummySize = 0x1000;
        auto* dummy =
            static_cast<std::uint8_t*>(::VirtualAlloc(nullptr, kDummySize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        check(dummy != nullptr, "dummy loader entry allocated");
        if (dummy != nullptr)
        {
          const auto image_base = reinterpret_cast<std::uintptr_t>(mapped.base);
          if constexpr (Traits::is_x64)
            *reinterpret_cast<std::uint64_t*>(dummy + 0x30) = image_base;
          else
            *reinterpret_cast<std::uint32_t*>(dummy + 0x18) = static_cast<std::uint32_t>(image_base);

          const int baseline = tls_node_count(loader.tls_list);
          check(baseline >= 0, "LdrpTlsList readable");

          StageRequest<Traits> state{};
          fill_request(state, mapped, image, 0);
          state.req.loader_entry = static_cast<typename Traits::Ptr>(reinterpret_cast<std::uintptr_t>(dummy));
          state.req.loader_tls_gate = static_cast<typename Traits::Ptr>(loader.handle_tls);
          state.req.loader_tls_list = static_cast<typename Traits::Ptr>(loader.tls_list);
          state.req.loader_ntdll_base = static_cast<typename Traits::Ptr>(loader.ntdll_base);
          state.req.loader_ntdll_size = static_cast<typename Traits::Ptr>(loader.ntdll_size);
          // Handler prologue: the gate compares it against the in-memory bytes.
          state.req.loader_prologue = *reinterpret_cast<const std::uint64_t*>(loader.handle_tls);
          // Rollback gate published by the host (verified releaser).
          state.req.loader_release_gate = static_cast<typename Traits::Ptr>(loader.release_tls);
          state.req.loader_release_prologue = loader.release_prologue;
          std::uint32_t release_status = 0xFFFFFFFFu;
          state.req.loader_release_slot =
              static_cast<typename Traits::Ptr>(reinterpret_cast<std::uintptr_t>(&release_status));

          const auto tls_result = tls_fn(&state.req);
          check(tls_result != 0, "loader-owned TLS adopted");
          if (tls_result == 0)
            std::println("  note: TLS stage failed (stage {}, status 0x{:08X})", state.context.stage(), state.status);
          const int adopted = tls_node_count(loader.tls_list);
          check(adopted == baseline + 1, "loader node added to LdrpTlsList");

          const auto rel_result = rel_fn(&state.req);
          check(rel_result == 1, "release stage reports success");
          if (rel_result != 1)
            std::println("  release status=0x{:08X}", release_status);
          else
            check(release_status == 0, "release NTSTATUS is success");
          const int after = tls_node_count(loader.tls_list);
          check(after == baseline, "LdrpTlsList back to baseline after rollback");
          if (after != baseline)
            std::println("  baseline={} adopted={} after={}", baseline, adopted, after);
          ::VirtualFree(dummy, 0, MEM_RELEASE);
        }
      }
    }
  }

  // ---- TLS zero-fill (C1 / P0-2) ----------------------------------------
  // MSVC stores a zero-initialised __declspec(thread) slot inside the raw
  // template, so the fixture alone has SizeOfZeroFill == 0. The test moves the
  // WHOLE template into SizeOfZeroFill (raw size 0, zero-fill = template size),
  // dirties the heap with the same size class, and then requires the slot to
  // read 0. With HeapAlloc flags 0 the block is heap garbage.
  {
    std::println("Tls (manual fallback, SizeOfZeroFill)");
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
      const auto templ = tls_template_size<Traits>(mapped.base, image);
      check(templ >= 0x14, "template size known");
      // Raw template 0, everything in SizeOfZeroFill: the manual path copies 0
      // bytes, so the whole block comes from the allocation.
      force_tls_zero_fill<Traits>(mapped.base, image, 0, templ);
      check(tls_zero_fill_size<Traits>(mapped.base, image) == templ, "SizeOfZeroFill forced");
      check(tls_template_size<Traits>(mapped.base, image) == 0, "raw template emptied");
      dirty_heap(templ);

      StageRequest<Traits> state{};
      fill_request(state, mapped, image, 0);
      const auto result = fn(&state.req);
      check(result != 0, "manual TLS installed with zero-fill");
      if (result != 0)
      {
        check(state.req.tls_block != 0, "block published with zero-fill");
        auto** array = tls_slot_array<Traits>();
        const auto idx = static_cast<std::size_t>(state.req.tls_index);
        auto* block = array != nullptr ? static_cast<std::uint8_t*>(array[idx]) : nullptr;
        check(block != nullptr, "block installed in TEB");
        if (block != nullptr)
        {
          // The fixture's TLS callback writes 0x11223344 into its initialised
          // sibling; that word is the only non-zero part of the block (the TLS
          // template layout differs between x64 and x86, so locate it).
          const std::uint32_t kInitMarker = 0x11223344u;
          std::size_t marker = templ;
          for (std::size_t i = 0; i + 4 <= templ; ++i)
          {
            if (*reinterpret_cast<const std::uint32_t*>(block + i) == kInitMarker)
            {
              marker = i;
              break;
            }
          }
          bool zero_filled = true;
          for (std::size_t i = 0; i < templ; ++i)
          {
            if (i >= marker && i < marker + 4)
              continue;
            zero_filled = zero_filled && block[i] == 0u;
          }
          check(zero_filled, "zero-fill region reads 0");
        }
        // Read through the mapped image's own TLS index: zero only if the
        // block was zero-initialised.
        using FnSlot = std::uint32_t(__stdcall*)();
        auto read = reinterpret_cast<FnSlot>(mapped_export(mapped.base, "tls_zero_value"));
        check(read != nullptr && read() == 0u, "zero-initialised TLS slot reads 0");
        // Release through the real cleanup stage.
        auto cleanup_code = build_stages<Traits, vein::codegen::MmTlsCleanupModule<Traits>>();
        auto cleanup = reinterpret_cast<StageFn>(cleanup_code.addr_of("ManualMap::TlsCleanup"));
        check(cleanup != nullptr, "cleanup stage emitted");
        if (cleanup != nullptr)
          (void)cleanup(&state.req);
        check(state.req.tls_block == 0, "zero-fill block released");
      }
      else
      {
        std::println("  status=0x{:08X} stage={}", state.status, state.context.stage());
      }
    }
  }

  // ---- TLS slot exhaustion (C1 / P1-1) ----------------------------------
  // Force the manual path with a completely full TEB slot array: the block was
  // already allocated by then, so the failed install must free it instead of
  // leaking it (the request never publishes it).
  {
    std::println("Tls (manual fallback, slot exhaustion)");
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
      auto** saved = tls_slot_array<Traits>();
      void* full_sentinel[64]{};
      for (auto& slot : full_sentinel)
        slot = reinterpret_cast<void*>(static_cast<std::uintptr_t>(0x1));
      set_tls_slot_array<Traits>(full_sentinel);

      const auto before = heap_usage();
      StageRequest<Traits> state{};
      fill_request(state, mapped, image, 0);
      const auto result = fn(&state.req);
      const auto after = heap_usage();

      set_tls_slot_array<Traits>(saved);

      check(result == 0, "install fails when all slots are busy");
      check(state.status == 0xC0000184u, "STATUS_DLL_INIT_FAILED recorded");
      check(state.req.tls_block == 0, "nothing published on the failing path");
      check(after.blocks == before.blocks, "no block left allocated on failure");
      check(after.bytes <= before.bytes, "no heap bytes leaked on failure");
      // Sanity: the full array is untouched.
      check(full_sentinel[0] == reinterpret_cast<void*>(static_cast<std::uintptr_t>(0x1)) &&
                full_sentinel[63] == reinterpret_cast<void*>(static_cast<std::uintptr_t>(0x1)),
            "slot array untouched");
    }
  }

  // ---- DllMain (standalone) --------------------------------------------
  {
    std::println("DllMain");
    // DllMain of an MSVC DLL enters _DllMainCRTStartup, which calls imported
    // CRT/kernel32 functions, so the imports stage must run first on the same
    // mapped copy (otherwise its IAT still holds unresolved name RVAs).
    auto code = build_stages<Traits, vein::codegen::MmImportsModule<Traits>, vein::codegen::MmDllMainModule<Traits>>();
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
        std::println("  status=0x{:08X} stage={}", state.status, state.context.stage());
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
    std::println("ManualMap (composed)");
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
        std::println("  result=0x{:X} base=0x{:X}", static_cast<unsigned long long>(result),
                     static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(mapped.base)));
      if (result == 0)
        std::println("  status=0x{:08X} stage={}", state.status, state.context.stage());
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
    std::println("ManualMap (composed, loader lock)");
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
        std::println("  status=0x{:08X} stage={}", state.status, state.context.stage());
      // The composed pipeline releases the lock in the final stage epilogue
      // (success path) and clears the held flag.
      check(state.req.loader_lock_held == 0, "lock released and flag cleared");
      check(state.req.loader_unlock_fn != 0, "unlock fn published");
    }
  }
#endif

  if (g_failures == 0)
    std::println("all stage checks passed");
  else
    std::println("{} check(s) failed", g_failures);
  return g_failures == 0 ? 0 : 1;
}
