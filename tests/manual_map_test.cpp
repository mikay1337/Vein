// M4 integration test: LoadLibraryX + ManualMap (same-arch self-injection
// and, when built, cross-arch fixtures).
//
// Same-arch: injects the native fixture DLL into THIS process.
// Cross-arch: uses the fixture built for the opposite arch from the
// cross/ subproject (only when the file exists in the build tree).
//
// Assertions per PRD FR-6/FR-7 acceptance:
//   * LoadLibraryX returns a non-null module handle.
//   * ManualMap returns the mapped base; imported/exported functions work;
//     DllMain ran (magic tag); TLS callback ran; exports resolve.
//   * ManualMap of a FALSE-DllMain DLL fails with stage == DllMain and
//     module_result == 0 (host reports the failure, image rolled back).
//   * Cross-arch ManualMap works when the fixture exists.

#include <Windows.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <format>
#include <print>
#include <string>
#include <vector>

#include "src/injection_host.hpp"  // internal: apply_cleanup_outcome (P1-3)

#include "vein/loadedr/ntdll_symbols.hpp"
#include "vein/pe/image.hpp"
#include "vein/process/memory.hpp"
#include "vein/process/process.hpp"
#include "vein/remote/engine.hpp"
#include "vein/vein.hpp"

namespace
{

int g_failures = 0;

// Test-only migration adapter: production exposes only InjectionParam and
// InjectionBuilder. These overloads keep older integration cases concise
// while routing them through the aggregate API.
auto inject_test(vein::Process& process, const vein::Image& image, vein::InjectionType method,
                 vein::ExecutionType executor, const vein::Options& options = {}) -> vein::Result<vein::InjectionResult>
{
  vein::InjectionParam param{
      .process = &process,
      .image = image,
      .method = method,
      .execution_type = executor,
      .timeout = options.timeout,
      .user_data = options.user_data,
      .options = options.options,
      .load_flags = options.load_flags,
      .log = options.log,
      .log_context = options.log_context,
      .dllmain_reserved = options.dllmain_reserved,
      .flags = options.flags,
  };
  return vein::inject(param);
}

auto inject_test(std::uint32_t pid, const vein::Image& image, vein::InjectionType method, vein::ExecutionType executor,
                 const vein::Options& options = {}) -> vein::Result<vein::InjectionResult>
{
  vein::InjectionParam param{
      .pid = pid,
      .image = image,
      .method = method,
      .execution_type = executor,
      .timeout = options.timeout,
      .user_data = options.user_data,
      .options = options.options,
      .load_flags = options.load_flags,
      .log = options.log,
      .log_context = options.log_context,
      .dllmain_reserved = options.dllmain_reserved,
      .flags = options.flags,
  };
  return vein::inject(param);
}
// Loader-owned TLS thread probe: a thread created after injection must get
// the mapped image's TLS template through the target loader.
struct TlsThreadProbe
{
  std::uint32_t (*fn)() = nullptr;
  std::uint32_t value = 0;
};

DWORD WINAPI tls_thread_proc(LPVOID param)
{
  auto* probe = static_cast<TlsThreadProbe*>(param);
  probe->value = probe->fn();
  return 0;
}

// Function-local `thread_local std::string` probe: fresh thread only.
struct TlsStringProbe
{
  const char* (*fn)() = nullptr;
  std::string value;
};

DWORD WINAPI tls_string_thread_proc(LPVOID param)
{
  auto* probe = static_cast<TlsStringProbe*>(param);
  probe->value = probe->fn();
  return 0;
}

void check(bool cond, const char* what)
{
  if (cond)
  {
    std::println("  [ok] {}", what);
  }
  else
  {
    std::println("  [FAIL] {}", what);
    ++g_failures;
  }
  std::fflush(stdout);
}

auto exe_dir() -> std::filesystem::path
{
  wchar_t buf[MAX_PATH];
  const DWORD len = ::GetModuleFileNameW(nullptr, buf, MAX_PATH);
  if (len == 0)
    return {};
  return std::filesystem::path(buf).parent_path();
}

using FnU32 = std::uint32_t(__stdcall*)();
using FnU64 = std::uint64_t(__stdcall*)();

// M9 C3: the target's LdrpTlsList head, resolved from this process's ntdll
// PDB (0 when the symbol is unavailable). Nodes are chained by Flink at +0,
// so the head's node count is the direct measure of loader TLS registrations.
auto loader_tls_list_head() -> std::uintptr_t
{
  auto process = vein::Process::open(::GetCurrentProcessId());
  if (!process)
    return 0;
  vein::RemoteMemory mem(process.value());
  const auto base = reinterpret_cast<std::uintptr_t>(::GetModuleHandleW(L"ntdll.dll"));
  if (base == 0)
    return 0;
  const auto* dos = reinterpret_cast<const std::uint8_t*>(base);
  const auto e_lfanew = *reinterpret_cast<const std::uint32_t*>(dos + 0x3C);
  const auto size_of_image = *reinterpret_cast<const std::uint32_t*>(dos + e_lfanew + 24 + 0x38);
  const auto sym = vein::loadedr::resolve_ntdll_tls_symbols(process.value(), mem, base, size_of_image);
  return sym.tls_list_rva == 0 ? 0 : base + sym.tls_list_rva;
}

auto tls_node_count(std::uintptr_t head) -> int
{
  if (head == 0)
    return -1;
  const std::uintptr_t* entry = reinterpret_cast<const std::uintptr_t*>(head);
  std::uintptr_t node = entry[0];  // Flink
  int count = 0;
  while (node != head && count < 4096)
  {
    ++count;
    node = *reinterpret_cast<const std::uintptr_t*>(node);
  }
  return count;
}

auto loader_lock_released(const std::filesystem::path& path) -> bool;

// Reads an Optional Header DataDirectory entry directly from a mapped image
// in this process (self-injection tests only).
auto mapped_directory_entry(std::uintptr_t image_base, unsigned id) -> std::pair<std::uint32_t, std::uint32_t>
{
  const auto* p = reinterpret_cast<const std::uint8_t*>(image_base);
  const auto e_lfanew = *reinterpret_cast<const std::uint32_t*>(p + 0x3C);
  const auto* opt = p + e_lfanew + 24;
  const auto magic = *reinterpret_cast<const std::uint16_t*>(opt);
  const unsigned dir_off = magic == 0x20B ? 112u : 96u;
  const auto* e = reinterpret_cast<const std::uint32_t*>(opt + dir_off + id * 8);
  return {e[0], e[1]};
}

auto call_export_u32(std::uintptr_t base, const char* name) -> std::uint32_t
{
  // Resolve via the real loader table is not available for manual maps;
  // instead the test reads the export by parsing the mapped image.
  // (Simpler: use GetProcAddress only for LoadLibraryX results.)
  (void)base;
  (void)name;
  return 0;
}

// Minimal local PE export walker over the on-disk image for the mapped
// case: the parse yields export RVA; the mapped base + RVA is the fn ptr.
auto resolve_export_rva(const vein::Image& image, const char* name) -> std::uint32_t
{
  const auto bytes = image.bytes();
  if (bytes.size() < 0x100)
    return 0;
  const auto* dos = reinterpret_cast<const std::uint8_t*>(bytes.data());
  const std::uint64_t e_lfanew = *reinterpret_cast<const std::uint32_t*>(dos + 0x3C);
  if (e_lfanew + 24 + 112 > bytes.size())
    return 0;
  const std::uint8_t* nt = dos + e_lfanew;
  const std::uint16_t magic = *reinterpret_cast<const std::uint16_t*>(nt + 24);
  const std::uint64_t dd_off = (magic == 0x20B) ? (e_lfanew + 24 + 112) : (e_lfanew + 24 + 96);
  const std::uint32_t exp_rva = *reinterpret_cast<const std::uint32_t*>(dos + dd_off);
  if (exp_rva == 0)
    return 0;
  auto rva2off = [&](std::uint32_t rva) -> std::uint64_t {
    const std::uint16_t nsec = *reinterpret_cast<const std::uint16_t*>(nt + 6);
    const std::uint16_t optsz = *reinterpret_cast<const std::uint16_t*>(nt + 20);
    const std::uint8_t* sec = nt + 24 + optsz;
    for (std::uint16_t i = 0; i < nsec; ++i)
    {
      const std::uint32_t va = *reinterpret_cast<const std::uint32_t*>(sec + i * 40 + 12);
      const std::uint32_t vsz = *reinterpret_cast<const std::uint32_t*>(sec + i * 40 + 8);
      const std::uint32_t rawsz = *reinterpret_cast<const std::uint32_t*>(sec + i * 40 + 16);
      const std::uint32_t rawptr = *reinterpret_cast<const std::uint32_t*>(sec + i * 40 + 20);
      const std::uint32_t span = vsz != 0 ? vsz : rawsz;
      if (rva >= va && rva < va + span)
        return static_cast<std::uint64_t>(rawptr) + (rva - va);
    }
    return rva;
  };
  const std::uint64_t exp_off = rva2off(exp_rva);
  if (exp_off + 40 > bytes.size())
    return 0;
  const std::uint32_t n_names = *reinterpret_cast<const std::uint32_t*>(dos + exp_off + 24);
  const std::uint32_t funcs_rva = *reinterpret_cast<const std::uint32_t*>(dos + exp_off + 28);
  const std::uint32_t names_rva = *reinterpret_cast<const std::uint32_t*>(dos + exp_off + 32);
  const std::uint32_t ords_rva = *reinterpret_cast<const std::uint32_t*>(dos + exp_off + 36);
  const std::uint32_t base_ord = *reinterpret_cast<const std::uint32_t*>(dos + exp_off + 16);
  (void)base_ord;
  const std::uint64_t names_off = rva2off(names_rva);
  const std::uint64_t ords_off = rva2off(ords_rva);
  const std::uint64_t funcs_off = rva2off(funcs_rva);
  for (std::uint32_t i = 0; i < n_names; ++i)
  {
    const std::uint32_t name_rva = *reinterpret_cast<const std::uint32_t*>(dos + names_off + i * 4);
    const std::uint64_t name_off = rva2off(name_rva);
    const char* ename = reinterpret_cast<const char*>(dos + name_off);
    std::string want(name);
    if (want == ename)
    {
      const std::uint16_t ord = *reinterpret_cast<const std::uint16_t*>(dos + ords_off + i * 2);
      return *reinterpret_cast<const std::uint32_t*>(dos + funcs_off + ord * 4);
    }
  }
  return 0;
}

void test_load_library_x(vein::Process& self)
{
  std::println("[loadlibraryx] same-arch self-injection");
  std::fflush(stdout);
  const auto path = exe_dir() / "vein_fixture_native.dll";
  std::println("    path={} exists={}", path.string(), static_cast<int>(std::filesystem::exists(path)));
  std::fflush(stdout);
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  std::println("    loaded ok={}", static_cast<int>(img.success()));
  std::fflush(stdout);
  if (!img)
    return;
  std::println("    calling inject(LoadLibraryX)...");
  std::fflush(stdout);
  auto res = inject_test(self, img.value(), vein::InjectionType::LoadLibraryX, vein::ExecutionType::NtCreateThreadEx);
  std::println("    inject returned ok={}", static_cast<int>(res.success()));
  std::fflush(stdout);
  check(res.success(), "LoadLibraryX inject succeeds");
  if (!res)
  {
    if (res.error().message.size() > 0)
      std::println("    error: {} (code {} stage {})", res.error().message, static_cast<unsigned>(res.error().code),
                   static_cast<unsigned>(res.error().stage));
    return;
  }
  check(res.value().image_base_or_module != 0, "LoadLibraryX returned non-null module");
  const auto mod = reinterpret_cast<HMODULE>(res.value().image_base_or_module);
  const auto fn = reinterpret_cast<FnU32>(::GetProcAddress(mod, "magic_value"));
  check(fn != nullptr, "GetProcAddress(magic_value) resolves");
  if (fn != nullptr)
    check(fn() == 0x4D414749u, "magic_value() == 0x4D414749");
}

void test_loader_variants(vein::Process& self)
{
  std::println("[loader] LoadLibraryExW + LdrLoadDll (M7)");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;

  // LoadLibraryExW with no flags: same result contract as LoadLibraryX.
  {
    auto res =
        inject_test(self, img.value(), vein::InjectionType::LoadLibraryExW, vein::ExecutionType::NtCreateThreadEx);
    check(res.success(), "LoadLibraryExW inject succeeds");
    if (res)
    {
      check(res.value().image_base_or_module != 0, "LoadLibraryExW returned non-null module");
      const auto mod = reinterpret_cast<HMODULE>(res.value().image_base_or_module);
      const auto fn = reinterpret_cast<FnU32>(::GetProcAddress(mod, "magic_value"));
      check(fn != nullptr && fn() == 0x4D414749u, "LoadLibraryExW module exports work");
    }
    else
    {
      std::println("    error: {} (code {})", res.error().message, static_cast<unsigned>(res.error().code));
    }
  }

  // LoadLibraryExW with a search flag: still loads by absolute path.
  {
    vein::Options opts{};
    opts.load_flags = static_cast<std::uint32_t>(vein::LoadLibraryFlag::SearchApplicationDir);
    auto res = inject_test(self, img.value(), vein::InjectionType::LoadLibraryExW,
                           vein::ExecutionType::NtCreateThreadEx, opts);
    check(res.success(), "LoadLibraryExW(SEARCH_APPLICATION_DIR) succeeds");
  }

  // LdrLoadDll: NTSTATUS-driven; base via result slot.
  {
    auto res = inject_test(self, img.value(), vein::InjectionType::LdrLoadDll, vein::ExecutionType::NtCreateThreadEx);
    check(res.success(), "LdrLoadDll inject succeeds");
    if (res)
    {
      check(res.value().image_base_or_module != 0, "LdrLoadDll returned non-null base");
      const std::uintptr_t base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
      // The loader-registered image's export must resolve like LoadLibraryX.
      const auto fn = reinterpret_cast<FnU32>(::GetProcAddress(reinterpret_cast<HMODULE>(base), "magic_value"));
      check(fn != nullptr && fn() == 0x4D414749u, "LdrLoadDll module exports work");
    }
    else
    {
      std::println("    error: {} (code {} nt 0x{:08X})", res.error().message, static_cast<unsigned>(res.error().code),
                   static_cast<unsigned>(res.error().nt_status));
    }
  }

  // Internal variants: gated off (no guessed RVAs) -> explicit Unsupported.
  for (const auto method : {vein::InjectionType::LdrpLoadDll, vein::InjectionType::LdrpLoadDllInternal})
  {
    auto res = inject_test(self, img.value(), method, vein::ExecutionType::NtCreateThreadEx);
    check(!res.success() && res.error().code == vein::ErrorCode::Unsupported,
          "internal loader variant rejected with Unsupported");
  }

  // Unknown load_flags bits are rejected before any target access.
  {
    vein::Options opts{};
    opts.load_flags = 0x00010000u;  // not a LOAD_LIBRARY_* bit
    auto res = inject_test(self, img.value(), vein::InjectionType::LoadLibraryExW,
                           vein::ExecutionType::NtCreateThreadEx, opts);
    check(!res.success() && res.error().code == vein::ErrorCode::InvalidArgument,
          "unknown load_flags rejected with InvalidArgument");
  }
}

void test_manual_map_same_arch(vein::Process& self)
{
  std::println("[manualmap] same-arch self-injection");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;
  // C3: baseline LdrpTlsList node count before this image registers a node.
  const auto tls_head = loader_tls_list_head();
  const int tls_baseline = tls_node_count(tls_head);
  auto res = inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
  check(res.success(), "ManualMap inject succeeds");
  if (!res)
  {
    if (res.error().message.size() > 0)
      std::println("    error: {} (code {} nt 0x{:08X} stage {})", res.error().message,
                   static_cast<unsigned>(res.error().code), static_cast<unsigned>(res.error().nt_status),
                   static_cast<unsigned>(res.error().stage));
    return;
  }
  const std::uintptr_t base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
  check(base != 0, "ManualMap returned non-null base");
  check(res.value().stage == vein::MapStage::Done, "stage == Done");
  check(res.value().cleanup_error.code == vein::ErrorCode::Ok, "cleanup succeeded on a healthy map");
  check(res.value().module_result != 0, "DllMain BOOL readback non-zero");

  const std::uint32_t magic_rva = resolve_export_rva(img.value(), "magic_value");
  check(magic_rva != 0, "export magic_value RVA resolves");
  if (magic_rva != 0)
  {
    const auto fn = reinterpret_cast<FnU32>(base + magic_rva);
    check(fn() == 0x4D414749u, "magic_value() == 0x4D414749 (reloc/import data ok)");
  }
  const std::uint32_t tag_rva = resolve_export_rva(img.value(), "dllmain_tag_value");
  if (tag_rva != 0)
  {
    const auto fn = reinterpret_cast<FnU32>(base + tag_rva);
    check(fn() == 0xD11A11u, "DllMain ran (dllmain_tag == 0xD11A11)");
  }
  const std::uint32_t tls_rva = resolve_export_rva(img.value(), "tls_cb_ran_value");
  if (tls_rva != 0)
  {
    const auto fn = reinterpret_cast<FnU32>(base + tls_rva);
    check(fn() == 1, "TLS callback ran (tls_cb_ran == 1)");
  }
  // TLS readback depends on which path the stub used:
  //  * Manual path: TLS is injection-thread scoped and the slot is cleared
  //    when the stub returns, so the main thread must NOT call
  //    thread_local_value() (its _tls_index slot stays NULL by design).
  //  * Loader-owned path: the loader allocated a real process TLS block, so a
  //    thread created after injection must see the image TLS template.
  const std::uint32_t thread_rva = resolve_export_rva(img.value(), "thread_local_value");
  if (res.value().loader_tls_owned && thread_rva != 0)
  {
    TlsThreadProbe probe{};
    probe.fn = reinterpret_cast<std::uint32_t (*)()>(base + thread_rva);
    HANDLE thread = ::CreateThread(nullptr, 0, &tls_thread_proc, &probe, 0, nullptr);
    check(thread != nullptr, "post-injection TLS probe thread created");
    if (thread != nullptr)
    {
      check(::WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0, "post-injection TLS probe thread finished");
      ::CloseHandle(thread);
      check(probe.value == 0xABCDEF01u, "new thread gets loader-owned TLS template (0xABCDEF01)");
    }
  }

  // Function-local static std::string: dynamic init inside the mapped image,
  // readable from the injecting thread after ManualMap returns.
  const std::uint32_t static_str_rva = resolve_export_rva(img.value(), "static_string_inside_fn");
  if (res.value().loader_tls_owned && static_str_rva != 0)
  {
    const auto fn = reinterpret_cast<const char* (*)()>(base + static_str_rva);
    const std::string got = fn() ? fn() : "";
    if (got != "static-inside-fn")
      std::println("    static_string_inside_fn={}", got);
    check(got == "static-inside-fn", "static std::string inside fn has initial value");
  }

  // Function-local thread_local std::string: only a thread created after the
  // injection has the loader TLS block, so probe it on a fresh thread.
  const std::uint32_t tls_str_rva = resolve_export_rva(img.value(), "thread_local_string_inside_fn");
  if (res.value().loader_tls_owned && tls_str_rva != 0)
  {
    TlsStringProbe probe{};
    probe.fn = reinterpret_cast<const char* (*)()>(base + tls_str_rva);
    HANDLE thread = ::CreateThread(nullptr, 0, &tls_string_thread_proc, &probe, 0, nullptr);
    check(thread != nullptr, "post-injection TLS string thread created");
    if (thread != nullptr)
    {
      check(::WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0, "post-injection TLS string thread finished");
      ::CloseHandle(thread);
      if (probe.value != "tls-inside-fn")
        std::println("    thread_local_string_inside_fn={}", probe.value);
      check(probe.value == "tls-inside-fn", "thread_local std::string inside fn has initial value on new thread");
    }
  }

  // M9 section mapping default for file-backed images.
  check(res.value().remote_alloc_kind == vein::RemoteAllocKind::SectionView, "file-backed ManualMap uses SectionView");
  check(res.value().remote_alloc_base == base, "SectionView alloc base == image base");
  MEMORY_BASIC_INFORMATION mbi{};
  if (::VirtualQuery(reinterpret_cast<void*>(base), &mbi, sizeof(mbi)) != 0)
  {
    // A SEC_IMAGE section view reports MEM_IMAGE (0x1000000); a non-image
    // section view reports MEM_MAPPED (0x40000). Either proves the image is
    // backed by a section view rather than a private allocation.
    std::println("    mapped view type=0x{:X} protect=0x{:X}", mbi.Type, mbi.Protect);
    check(mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED, "mapped view type is image/mapped (not MEM_PRIVATE)");
  }

  // M9.5 clean data directories: selected entries are zeroed in the mapped
  // header, export stays intact, and the header page is back to RO.
  {
    const unsigned cleaned[] = {1, 3, 5, 6, 9, 11, 12, 13};
    bool all_zero = true;
    for (const unsigned id : cleaned)
    {
      const auto [rva, size] = mapped_directory_entry(base, id);
      if (rva != 0 || size != 0)
      {
        std::println("    directory[{}] not cleared: rva=0x{:X} size=0x{:X}", id, rva, size);
        all_zero = false;
      }
    }
    check(all_zero, "selected data directories cleared");
    const auto [export_rva, export_size] = mapped_directory_entry(base, 0);
    check(export_rva != 0 && export_size != 0, "export directory preserved");
    const auto [lcfg_rva, lcfg_size] = mapped_directory_entry(base, 10);
    // LoadConfig may be cleared (no GuardCF) or preserved (GuardCF active).
    if (lcfg_rva != 0 || lcfg_size != 0)
      std::println("    note: LoadConfig preserved (rva=0x{:X} size=0x{:X})", lcfg_rva, lcfg_size);
    MEMORY_BASIC_INFORMATION hdr{};
    if (::VirtualQuery(reinterpret_cast<void*>(base), &hdr, sizeof(hdr)) != 0)
      check((hdr.Protect & 0xFF) == PAGE_READONLY, "header page restored to PAGE_READONLY after clean");
  }

  check(loader_lock_released(exe_dir() / "vein_fixture_native.dll"), "loader lock released after successful ManualMap");

  // M9.6 dummy-entry lifecycle: a SectionView cannot be extended, so the dummy
  // LDR_DATA_TABLE_ENTRY lives in a separate RW block. The stub detaches it
  // from LdrpTlsList and the host frees it before returning, so the result must
  // NOT hand out that (now dangling) address for a SectionView.
  if (res.value().loader_tls_owned)
  {
    // M9 C2: the shared gate verdict must be published on the result. When the
    // target PDB has LdrpReleaseTlsEntry, the releaser RVA is reported and
    // rollback is marked available (wired up in C3); release_image still
    // refuses until then.
    if (res.value().loader_tls_rollback_available)
    {
      check(res.value().loader_release_tls_rva != 0, "C2: releaser RVA published with the gate");
      check(res.value().loader_handle_tls_rva != 0, "C2: handler RVA published with the gate");
    }
    else
    {
      std::println("    note: loader TLS rollback gate closed (no releaser symbol)");
      check(res.value().loader_release_tls_rva == 0, "C2: closed gate reports no releaser RVA");
    }
    // C3: the rollback gate keeps the dummy entry resident (the loader node
    // references it) and reports it, so release_image can unlink the node.
    check(res.value().remote_loader_aux_base != 0, "SectionView: resident dummy entry is reported");
    check(res.value().remote_loader_aux_size != 0, "SectionView: resident dummy entry reports a size");
    check(res.value().loader_aux_separate, "SectionView: dummy entry is a separate allocation");
    check(res.value().loader_tls_entry != 0, "C3: dummy loader entry published");
    check(res.value().loader_release_tls != 0, "C3: verified releaser published");
    if (tls_baseline >= 0)
      check(tls_node_count(tls_head) == tls_baseline + 1, "C3: image registered one LdrpTlsList node");

    // A result whose gate fields are missing cannot be rolled back safely:
    // release_image must refuse instead of unmapping a registered image.
    {
      auto gate_less = res.value();
      gate_less.loader_release_tls = 0;
      const auto refused = vein::release_image(self, gate_less);
      check(!refused.success() && refused.error().code == vein::ErrorCode::Unsupported,
            "release_image refuses a loader-owned result without a published gate");
      MEMORY_BASIC_INFORMATION resident{};
      const bool still_mapped =
          ::VirtualQuery(reinterpret_cast<void*>(base), &resident, sizeof(resident)) != 0 && resident.State != MEM_FREE;
      check(still_mapped, "refused release leaves the registered image mapped");
      // M9 audit follow-up (#1): a refused release must not advance the
      // progress flags, so the original result can still be released.
      check(!gate_less.released, "refused release leaves released flag clear");
    }

    // release_image must roll the node back in the target, then unmap.
    const auto rel = vein::release_image(self, res.value());
    check(rel.success(), "release_image rolls back loader-owned TLS result");
    if (!rel.success())
      std::println("    release error: {}", rel.error().message);
    if (tls_baseline >= 0)
      check(tls_node_count(tls_head) == tls_baseline, "C3: LdrpTlsList back to baseline after release");
    MEMORY_BASIC_INFORMATION still{};
    const bool released =
        ::VirtualQuery(reinterpret_cast<void*>(base), &still, sizeof(still)) == 0 || still.State == MEM_FREE;
    check(released, "loader-owned image unmapped after rollback");
    // M9 audit follow-up (#1): a second release on the same result is a no-op
    // success and never touches the already-freed aux block or image.
    check(res.value().released && res.value().loader_tls_unlinked, "release progress flags recorded");
    const auto rel_again = vein::release_image(self, res.value());
    check(rel_again.success(), "second release_image on a released result is a no-op success");
    if (tls_baseline >= 0)
      check(tls_node_count(tls_head) == tls_baseline, "C3: second release leaves LdrpTlsList at baseline");
  }
  else
  {
    check(res.value().remote_loader_aux_base == 0, "no loader metadata allocated without the gate");
    // Rollback discipline: release the mapped image via the public helper.
    check(vein::release_image(self, res.value()).success(), "release_image succeeds");
    MEMORY_BASIC_INFORMATION after{};
    const bool released =
        ::VirtualQuery(reinterpret_cast<void*>(base), &after, sizeof(after)) == 0 || after.State == MEM_FREE;
    check(released, "released section view is no longer mapped");
    check(res.value().released, "release marks the result released");
    check(vein::release_image(self, res.value()).success(), "second release_image is a no-op success");
  }
}

// --- ThreadHijack victim ---------------------------------------------------
// The executor's hijack pass 0 only considers threads in user mode (Ready /
// Running), so the victim must be RUNNING user code, not sitting in a wait.
// A volatile increment loop is the canonical shape (see execution_test.cpp).
struct HijackSpinner
{
  volatile std::uint32_t ticks = 0;
  volatile std::uint32_t stop = 0;
  const char* name = nullptr;
};

DWORD WINAPI hijack_spinner_proc(LPVOID param)
{
  auto* spin = static_cast<HijackSpinner*>(param);
  // `name` is intentionally untouched here: if the hijack restores the
  // context correctly this thread keeps running this loop, and the test only
  // reads `ticks`.
  std::uint32_t local = 0;
  while (spin->stop == 0)
  {
    ++local;
    spin->ticks = local;
  }
  return local;
}

// ManualMap executed through ThreadHijack instead of NtCreateThreadEx: the
// pipeline runs on a redirected victim thread, which must be restored to its
// original instruction pointer afterwards (the stub jumps back itself).
void test_manual_map_thread_hijack(vein::Process& self, bool under_loader_lock)
{
  std::println("[manualmap] ThreadHijack{}", under_loader_lock ? " (RunUnderLdrLock)" : "");

  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "hijack fixture image loads");
  if (!img)
    return;

  HijackSpinner spin{};
  HANDLE thread = ::CreateThread(nullptr, 0, &hijack_spinner_proc, &spin, 0, nullptr);
  check(thread != nullptr, "hijack victim thread created");
  if (thread == nullptr)
    return;
  // Let the spinner settle into the loop before the hijack picks it.
  ::Sleep(150);

  vein::Options opts{};
  // The full ManualMap pipeline runs inside the victim: give it more headroom
  // than the 5s routine default (imports + TLS + DllMain).
  opts.timeout = std::chrono::milliseconds(10000);
  if (under_loader_lock)
    opts.options = vein::make_options(vein::ManualMapOptions::RunUnderLdrLock);

  const std::uint32_t ticks_before = spin.ticks;

  auto res = inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::ThreadHijack, opts);
  check(res.success(), "ManualMap(ThreadHijack) inject succeeds");
  if (!res)
  {
    std::println("    error: {} (code {} nt 0x{:08X} stage {})", res.error().message,
                 static_cast<unsigned>(res.error().code), static_cast<unsigned>(res.error().nt_status),
                 static_cast<unsigned>(res.error().stage));
    // Do not assert on the mapped image when the pipeline failed; just stop
    // the victim and bail out.
    spin.stop = 1;
    ::WaitForSingleObject(thread, 5000);
    ::CloseHandle(thread);
    return;
  }

  const std::uintptr_t base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
  check(base != 0, "hijack: image base non-null");
  check(res.value().stage == vein::MapStage::Done, "hijack: stage == Done");
  check(res.value().module_result != 0, "hijack: DllMain BOOL readback non-zero");

  const std::uint32_t magic_rva = resolve_export_rva(img.value(), "magic_value");
  if (magic_rva != 0)
    check(reinterpret_cast<FnU32>(base + magic_rva)() == 0x4D414749u,
          "hijack: magic_value() == 0x4D414749 (reloc/imports ok)");
  const std::uint32_t tag_rva = resolve_export_rva(img.value(), "dllmain_tag_value");
  if (tag_rva != 0)
    check(reinterpret_cast<FnU32>(base + tag_rva)() == 0xD11A11u, "hijack: DllMain ran on the redirected thread");
  const std::uint32_t tls_rva = resolve_export_rva(img.value(), "tls_cb_ran_value");
  if (tls_rva != 0)
    check(reinterpret_cast<FnU32>(base + tls_rva)() == 1, "hijack: TLS callback ran");

  // The hijack must hand the victim back to its original code: a restored
  // context keeps incrementing the spinner. This is what ThreadHijack adds
  // over NtCreateThreadEx and is the whole point of the test.
  ::Sleep(100);
  const std::uint32_t ticks_after = spin.ticks;
  check(ticks_after != ticks_before, "hijack: victim thread resumed its original loop");
  check(::WaitForSingleObject(thread, 0) == WAIT_TIMEOUT, "hijack: victim thread is still alive");

  check(loader_lock_released(exe_dir() / "vein_fixture_native.dll"),
        under_loader_lock ? "hijack: loader lock released (RunUnderLdrLock)" : "hijack: loader lock released");

  spin.stop = 1;
  ::WaitForSingleObject(thread, 5000);
  ::CloseHandle(thread);

  // Release discipline matches the NtCreateThreadEx path: loader-owned TLS
  // is rolled back in-target first, everything else unmaps cleanly.
  if (res.value().loader_tls_owned)
  {
    check(vein::release_image(self, res.value()).success(), "hijack: release_image rolls back loader-owned TLS result");
  }
  else
  {
    check(vein::release_image(self, res.value()).success(), "hijack: release_image succeeds");
  }
}

bool range_has_no_rwx(std::uintptr_t base, std::size_t size)
{
  std::uintptr_t addr = base;
  const std::uintptr_t end = base + size;
  MEMORY_BASIC_INFORMATION mbi{};
  while (addr < end && ::VirtualQuery(reinterpret_cast<void*>(addr), &mbi, sizeof(mbi)) != 0)
  {
    const DWORD prot = mbi.Protect & 0xFF;
    if (prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY)
      return false;
    const std::uintptr_t next = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    if (next <= addr)
      break;
    addr = next;
  }
  return true;
}

// M10 option gates (P2-2): every ManualMapOptions bit must actually reach the
// pipeline, and the default no-RWX guarantee must hold for all of them except
// the explicit opt-out (NoSetPageProtections).
void test_manual_map_option_gates(vein::Process& self)
{
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "options fixture image loads");
  if (!img)
    return;
  const auto image_size = static_cast<std::size_t>(img.value().size_of_image());

  auto map_with = [&](vein::OptionBits bits) {
    vein::Options opts{};
    opts.options = bits;
    return inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx, opts);
  };
  auto within_image = [&](std::uintptr_t value, std::uintptr_t base) {
    return value >= base && value < base + image_size;
  };
  // First IAT slot of the image (resolved: a module address; unresolved: the
  // IMAGE_IMPORT_BY_NAME RVA the loader would have walked).
  auto first_iat = [&](std::uintptr_t base) -> std::uintptr_t {
    const auto imports = img.value().directory(1);
    if (!imports.valid())
      return 0;
    const auto iat_rva = *reinterpret_cast<const std::uint32_t*>(base + imports.rva + 16);
    if (iat_rva == 0)
      return 0;
    return *reinterpret_cast<const std::uintptr_t*>(base + iat_rva);
  };

  // NoRunDllMain: entry point skipped, DllMain tag stays 0.
  {
    std::println("[manualmap] option NoRunDllMain");
    auto res = map_with(vein::make_options(vein::ManualMapOptions::NoRunDllMain));
    check(res.success(), "NoRunDllMain inject succeeds");
    if (res)
    {
      const auto base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
      check(res.value().stage == vein::MapStage::Done, "NoRunDllMain: stage == Done");
      check(res.value().module_result == 0, "NoRunDllMain: no DllMain result");
      const auto tag_rva = resolve_export_rva(img.value(), "dllmain_tag_value");
      if (tag_rva != 0)
        check(reinterpret_cast<FnU32>(base + tag_rva)() == 0, "NoRunDllMain: DllMain really did not run");
      check(range_has_no_rwx(base, image_size), "NoRunDllMain: no RWX residue");
      check(vein::release_image(self, res.value()).success(), "NoRunDllMain: release succeeds");
    }
  }

  // NoExcuteTls: TLS stage skipped entirely (no loader-owned TLS adopted, no
  // TLS callback executed).
  {
    std::println("[manualmap] option NoExcuteTls");
    auto res = map_with(vein::make_options(vein::ManualMapOptions::NoExcuteTls));
    check(res.success(), "NoExcuteTls inject succeeds");
    if (res)
    {
      const auto base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
      check(!res.value().loader_tls_owned, "NoExcuteTls: no loader-owned TLS");
      const auto tls_rva = resolve_export_rva(img.value(), "tls_cb_ran_value");
      if (tls_rva != 0)
        check(reinterpret_cast<FnU32>(base + tls_rva)() == 0, "NoExcuteTls: TLS callback did not run");
      check(range_has_no_rwx(base, image_size), "NoExcuteTls: no RWX residue");
      check(vein::release_image(self, res.value()).success(), "NoExcuteTls: release succeeds");
    }
  }

  // NoResolveImport: IAT keeps the thunk RVA instead of a module address.
  // Combined with NoRunDllMain because the CRT startup behind DllMain calls
  // imported kernel32 functions - running it with an unresolved IAT would
  // crash the target (which is exactly what the option means).
  {
    std::println("[manualmap] option NoResolveImport");
    auto res =
        map_with(vein::make_options(vein::ManualMapOptions::NoResolveImport, vein::ManualMapOptions::NoRunDllMain));
    check(res.success(), "NoResolveImport inject succeeds");
    if (res)
    {
      const auto base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
      const auto iat = first_iat(base);
      check(iat != 0 && iat < image_size, "NoResolveImport: IAT still holds the thunk RVA");
      check(range_has_no_rwx(base, image_size), "NoResolveImport: no RWX residue");
      check(vein::release_image(self, res.value()).success(), "NoResolveImport: release succeeds");
    }
    // Control: the default path resolves that same slot outside the image.
    auto resolved = map_with(0);
    check(resolved.success(), "control inject succeeds");
    if (resolved)
    {
      const auto base = static_cast<std::uintptr_t>(resolved.value().image_base_or_module);
      const auto iat = first_iat(base);
      check(iat != 0 && !within_image(iat, base), "control: IAT holds a resolved module address");
      check(vein::release_image(self, resolved.value()).success(), "control: release succeeds");
    }
  }

  // NoResolveDelayImport: the fixture has no delay imports, so the gate is a
  // no-op here - assert it does not break the pipeline or leave RWX.
  {
    std::println("[manualmap] option NoResolveDelayImport");
    auto res = map_with(vein::make_options(vein::ManualMapOptions::NoResolveDelayImport));
    check(res.success(), "NoResolveDelayImport inject succeeds");
    if (res)
    {
      const auto base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
      check(res.value().stage == vein::MapStage::Done, "NoResolveDelayImport: stage == Done");
      check(range_has_no_rwx(base, image_size), "NoResolveDelayImport: no RWX residue");
      check(vein::release_image(self, res.value()).success(), "NoResolveDelayImport: release succeeds");
    }
  }

  // NoEnableExceptions: exception stage skipped (x64 function table absent).
  {
    std::println("[manualmap] option NoEnableExceptions");
    auto res = map_with(vein::make_options(vein::ManualMapOptions::NoEnableExceptions));
    check(res.success(), "NoEnableExceptions inject succeeds");
    if (res)
    {
      const auto base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
      check(res.value().stage == vein::MapStage::Done, "NoEnableExceptions: stage == Done");
      check(range_has_no_rwx(base, image_size), "NoEnableExceptions: no RWX residue");
      check(vein::release_image(self, res.value()).success(), "NoEnableExceptions: release succeeds");
    }
  }

  // NoSetPageProtections: explicit opt-out of the no-RWX guarantee, so the
  // staging RWX must still be there (the option is honoured, not ignored).
  {
    std::println("[manualmap] option NoSetPageProtections");
    auto res = map_with(vein::make_options(vein::ManualMapOptions::NoSetPageProtections));
    check(res.success(), "NoSetPageProtections inject succeeds");
    if (res)
    {
      const auto base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
      check(!range_has_no_rwx(base, image_size), "NoSetPageProtections: staging RWX is preserved");
      check(vein::release_image(self, res.value()).success(), "NoSetPageProtections: release succeeds");
    }
  }

  // MapFromMemory: forces allocate+copy even for a file-backed image.
  {
    std::println("[manualmap] option MapFromMemory");
    auto res = map_with(vein::make_options(vein::ManualMapOptions::MapFromMemory));
    check(res.success(), "MapFromMemory inject succeeds");
    if (res)
    {
      const auto base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
      check(res.value().remote_alloc_kind == vein::RemoteAllocKind::PrivateAllocation,
            "MapFromMemory: private allocation instead of section view");
      check(range_has_no_rwx(base, image_size), "MapFromMemory: no RWX residue");
      check(vein::release_image(self, res.value()).success(), "MapFromMemory: release succeeds");
    }
  }
}

// P1-5: Cleanup zeroes the TLS directory in the mapped header. That is only
// safe if nothing else needs it - in particular a thread created after the
// cleanup must still receive the loader-owned TLS block (the loader node keeps
// its own copy of the directory). This test asserts BOTH halves: the entry is
// gone AND new threads still see the template. If it ever fails, TLS (and
// Exception) must be removed from the clean list.
void test_manual_map_clean_tls_directory(vein::Process& self)
{
  std::println("[manualmap] Cleanup zeroes TLS directory; new threads keep TLS");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "clean TLS fixture loads");
  if (!img)
    return;
  vein::Options opts{};
  opts.options = vein::make_options(vein::ManualMapOptions::CleanDataDir, vein::ManualMapOptions::ShiftModuleBase,
                                    vein::ManualMapOptions::RunUnderLdrLock);
  auto res =
      inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx, opts);
  check(res.success(), "CleanDataDir inject succeeds");
  if (!res)
    return;
  const auto base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
  const auto [tls_rva, tls_size] = mapped_directory_entry(base, 9);
  check(tls_rva == 0 && tls_size == 0, "TLS directory entry is cleared");

  const std::uint32_t thread_rva = resolve_export_rva(img.value(), "thread_local_value");
  if (res.value().loader_tls_owned && thread_rva != 0)
  {
    TlsThreadProbe probe{};
    probe.fn = reinterpret_cast<std::uint32_t (*)()>(base + thread_rva);
    HANDLE thread = ::CreateThread(nullptr, 0, &tls_thread_proc, &probe, 0, nullptr);
    check(thread != nullptr, "post-cleanup TLS probe thread created");
    if (thread != nullptr)
    {
      check(::WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0, "post-cleanup TLS probe thread finished");
      ::CloseHandle(thread);
      check(probe.value == 0xABCDEF01u, "new thread after Cleanup still gets the loader-owned TLS template");
    }
  }
  else
  {
    std::println("    note: loader-owned TLS not adopted; new-thread probe skipped");
  }
  check(vein::release_image(self, res.value()).success(), "clean TLS release succeeds");
}

void test_manual_map_copy_fallback(vein::Process& self)
{
  std::println("[manualmap] memory image uses allocate+copy fallback");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  std::vector<std::uint8_t> data;
  {
    std::FILE* f = nullptr;
    if (::_wfopen_s(&f, path.c_str(), L"rb") == 0 && f != nullptr)
    {
      std::fseek(f, 0, SEEK_END);
      const long len = std::ftell(f);
      std::fseek(f, 0, SEEK_SET);
      if (len > 0)
      {
        data.resize(static_cast<std::size_t>(len));
        (void)std::fread(data.data(), 1, data.size(), f);
      }
      std::fclose(f);
    }
  }
  check(!data.empty(), "fixture bytes read");
  if (data.empty())
    return;
  auto img = vein::Image::from_memory(data);
  check(img.success(), "memory image parses");
  if (!img)
    return;
  auto res = inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
  check(res.success(), "ManualMap(memory image) succeeds");
  if (!res)
  {
    std::println("    error: {} (code {} stage {})", res.error().message, static_cast<unsigned>(res.error().code),
                 static_cast<unsigned>(res.error().stage));
    return;
  }
  const std::uintptr_t base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
  check(res.value().remote_alloc_kind == vein::RemoteAllocKind::PrivateAllocation,
        "memory image falls back to PrivateAllocation");
  MEMORY_BASIC_INFORMATION mbi{};
  if (::VirtualQuery(reinterpret_cast<void*>(base), &mbi, sizeof(mbi)) != 0)
    check(mbi.Type == MEM_PRIVATE, "fallback allocation type is MEM_PRIVATE");
  const std::uint32_t magic_rva = resolve_export_rva(img.value(), "magic_value");
  if (magic_rva != 0)
  {
    const auto fn = reinterpret_cast<FnU32>(base + magic_rva);
    check(fn() == 0x4D414749u, "fallback magic_value() works");
  }
  // PrivateAllocation two-path: loader metadata (when adopted) is embedded in
  // the same region as the tail after the page-rounded image.
  const std::uint64_t image_span = (img.value().size_of_image() + 0xFFFull) & ~0xFFFull;
  if (res.value().loader_tls_owned)
  {
    const std::uintptr_t expected_aux = base + static_cast<std::uintptr_t>(image_span);
    check(res.value().remote_loader_aux_base == expected_aux,
          "fallback loader metadata is embedded in the allocation tail");
    check(res.value().remote_loader_aux_size >= 0x200, "embedded loader metadata has a size");
    check(res.value().remote_alloc_size == image_span + res.value().remote_loader_aux_size,
          "fallback remote_alloc_size includes embedded loader metadata");
    check(res.value().remote_alloc_base == base, "fallback remote_alloc_base unchanged");
    // Tail page is writable (TlsIndex lives in the entry) and not executable.
    MEMORY_BASIC_INFORMATION tail{};
    if (::VirtualQuery(reinterpret_cast<void*>(expected_aux), &tail, sizeof(tail)) != 0)
    {
      check(tail.Type == MEM_PRIVATE, "embedded tail is part of the private allocation");
      check((tail.Protect & 0xFF) == PAGE_READWRITE, "embedded tail is PAGE_READWRITE");
    }
    check(range_has_no_rwx(base, res.value().remote_alloc_size),
          "fallback allocation has no RWX pages (including tail)");
    check(vein::release_image(self, res.value()).success(),
          "fallback release_image rolls back loader-owned TLS result");
  }
  else
  {
    check(res.value().remote_loader_aux_base == 0, "fallback: no metadata without the gate");
    check(vein::release_image(self, res.value()).success(), "fallback release_image succeeds");
  }
}

void test_manual_map_shift(vein::Process& self)
{
  std::println("[manualmap] Vein-selected image shift");
  check(!vein::has_option(vein::kDefaultManualMapOptions, vein::ManualMapOptions::ShiftModuleBase),
        "ShiftModuleBase is opt-in by default");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;
  vein::Options opts{};
  opts.options = vein::set_option(vein::kDefaultManualMapOptions, vein::ManualMapOptions::ShiftModuleBase);
  auto res =
      inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx, opts);
  check(res.success(), "ManualMap(shifted) succeeds");
  if (!res)
  {
    std::println("    error: {} (code {} stage {})", res.error().message, static_cast<unsigned>(res.error().code),
                 static_cast<unsigned>(res.error().stage));
    return;
  }
  const std::uintptr_t image_base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
  const std::uintptr_t alloc_base = res.value().remote_alloc_base;
  check(res.value().remote_alloc_kind == vein::RemoteAllocKind::PrivateAllocation,
        "shifted image uses PrivateAllocation");
  const std::uintptr_t shift = image_base - alloc_base;
  check(shift >= 0x10000 && shift <= (16u << 20) && (shift & 0xFFFFu) == 0,
        "Vein-selected shift is 64 KiB aligned and within 16 MiB");
  // Page-rounded image span, plus the embedded loader-metadata tail when the
  // exact-build gate matched (PrivateAllocation two-path placement).
  const std::size_t image_span = static_cast<std::size_t>((img.value().size_of_image() + 0xFFFull) & ~0xFFFull);
  const std::size_t total = static_cast<std::size_t>(shift) + image_span +
                            (res.value().loader_tls_owned ? res.value().remote_loader_aux_size : 0);
  check(res.value().remote_alloc_size == total, "remote_alloc_size == shift + image span (+ metadata)");
  if (res.value().loader_tls_owned)
  {
    const std::uintptr_t expected_aux = alloc_base + shift + image_span;
    check(res.value().remote_loader_aux_base == expected_aux,
          "shifted loader metadata is embedded in the allocation tail");
    MEMORY_BASIC_INFORMATION tail{};
    if (::VirtualQuery(reinterpret_cast<void*>(expected_aux), &tail, sizeof(tail)) != 0)
    {
      check(tail.Type == MEM_PRIVATE, "shifted embedded tail is part of the private allocation");
      check((tail.Protect & 0xFF) == PAGE_READWRITE, "shifted embedded tail is PAGE_READWRITE");
    }
  }
  else
  {
    check(res.value().remote_loader_aux_base == 0, "shifted: no metadata without the gate");
  }

  const std::uint32_t magic_rva = resolve_export_rva(img.value(), "magic_value");
  const std::uint32_t self_rva = resolve_export_rva(img.value(), "self_addr_value");
  check(magic_rva != 0 && self_rva != 0, "shift exports resolve");
  if (magic_rva != 0)
  {
    const auto fn = reinterpret_cast<FnU32>(image_base + magic_rva);
    check(fn() == 0x4D414749u, "shifted magic_value() works");
  }
  if (self_rva != 0)
  {
    const auto fn = reinterpret_cast<FnU64>(image_base + self_rva);
    check(fn() == static_cast<std::uint64_t>(image_base), "shifted DllMain instance == shifted image base");
  }

  // Prefix must not be accessible (PAGE_NOACCESS) and nothing may remain RWX.
  if (alloc_base != 0 && shift != 0)
  {
    MEMORY_BASIC_INFORMATION mbi{};
    if (::VirtualQuery(reinterpret_cast<void*>(alloc_base), &mbi, sizeof(mbi)) != 0)
      check((mbi.Protect & 0xFF) == PAGE_NOACCESS, "shift prefix is PAGE_NOACCESS");
  }
  bool rwx = false;
  std::uintptr_t addr = alloc_base;
  const std::uintptr_t end = alloc_base + total;
  MEMORY_BASIC_INFORMATION wi{};
  while (addr < end && ::VirtualQuery(reinterpret_cast<void*>(addr), &wi, sizeof(wi)) != 0)
  {
    const DWORD prot = wi.Protect & 0xFF;
    if (prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY)
      rwx = true;
    const std::uintptr_t next = reinterpret_cast<std::uintptr_t>(wi.BaseAddress) + wi.RegionSize;
    if (next <= addr)
      break;
    addr = next;
  }
  check(!rwx, "shifted allocation has no RWX pages");

  if (res.value().loader_tls_owned)
  {
    check(vein::release_image(self, res.value()).success(), "shifted release_image rolls back loader-owned TLS result");
    MEMORY_BASIC_INFORMATION after{};
    const bool released =
        ::VirtualQuery(reinterpret_cast<void*>(alloc_base), &after, sizeof(after)) == 0 || after.State == MEM_FREE;
    check(released, "shifted loader-owned image unmapped after rollback");
  }
  else
  {
    check(vein::release_image(self, res.value()).success(), "shifted release_image succeeds");
    MEMORY_BASIC_INFORMATION after{};
    const bool released =
        ::VirtualQuery(reinterpret_cast<void*>(alloc_base), &after, sizeof(after)) == 0 || after.State == MEM_FREE;
    check(released, "shifted allocation released");
  }
}

struct LoaderProbe
{
  const wchar_t* path;
  HMODULE module;
  DWORD error;
};

auto WINAPI loader_probe_thread(void* param) -> DWORD
{
  auto* probe = static_cast<LoaderProbe*>(param);
  probe->module = ::LoadLibraryW(probe->path);
  probe->error = probe->module == nullptr ? ::GetLastError() : 0;
  if (probe->module != nullptr)
    ::FreeLibrary(probe->module);
  return 0;
}

// Proves the target's loader lock was released: another load from the same
// process must complete promptly. If the ManualMap stub leaked the lock this
// worker blocks inside LoadLibraryW and the wait times out.
auto loader_lock_released(const std::filesystem::path& path) -> bool
{
  LoaderProbe probe{path.c_str(), nullptr, 0};
  HANDLE thread = ::CreateThread(nullptr, 0, &loader_probe_thread, &probe, 0, nullptr);
  if (thread == nullptr)
    return false;
  const DWORD wait = ::WaitForSingleObject(thread, 5000);
  if (wait != WAIT_OBJECT_0)
  {
    ::TerminateThread(thread, 0);
    ::CloseHandle(thread);
    return false;
  }
  ::CloseHandle(thread);
  return true;
}

// M9 C4 (P1-3): a Cleanup failure after a fully mapped module must be
// reported ON the result instead of discarding it - the result holds the only
// address able to release the image. The decision is host-side and pure, so it
// is exercised directly; forcing NtProtectVirtualMemory to fail in the middle
// of an injection is not reproducible from the public API.
void test_cleanup_failure_keeps_ownership()
{
  std::println("[manualmap] Cleanup failure keeps the mapped image");
  vein::InjectionResult mapped{};
  mapped.remote_alloc_base = 0x1000;
  mapped.remote_alloc_size = 0x2000;
  mapped.stage = vein::MapStage::Done;

  const auto kept = vein::detail::apply_cleanup_outcome(
      mapped, vein::Result<void>::err(vein::ErrorCode::RemoteError, "protect failed"));
  check(kept.stage == vein::MapStage::Cleanup, "cleanup failure stage == Cleanup");
  check(kept.cleanup_error.code == vein::ErrorCode::RemoteError, "cleanup error is attached");
  check(kept.remote_alloc_base == 0x1000, "cleanup failure keeps the allocation address");

  const auto clean = vein::detail::apply_cleanup_outcome(mapped, vein::Result<void>::ok());
  check(clean.stage == vein::MapStage::Done, "successful cleanup keeps the stage");
  check(clean.cleanup_error.code == vein::ErrorCode::Ok, "successful cleanup attaches no error");
}

// M9 audit follow-up (#1): release_image records completed steps, so a retry
// after a partial failure resumes at the failed step instead of touching remote
// allocations that were already freed. The TLS step is forced to fail with a
// bad prologue gate on a result whose TLS stage never ran (NoExcuteTls), so the
// import block is freed first and then the retry fails again at TLS without
// re-reading the freed block.
void test_release_retry_after_partial_failure(vein::Process& self)
{
  std::println("[manualmap] release retry resumes after a partial failure");
  auto img = vein::Image::load_file(exe_dir() / "vein_fixture_native.dll");
  check(img.success(), "retry fixture image loads");
  if (!img)
    return;
  vein::Options options{};
  options.options = vein::set_option(vein::kDefaultManualMapOptions, vein::ManualMapOptions::NoExcuteTls);
  auto res =
      inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx, options);
  check(res.success(), "retry fixture ManualMap succeeds");
  if (!res)
    return;
  auto result = res.value();
  check(!result.loader_tls_owned, "NoExcuteTls leaves loader-owned TLS unused");
  if (result.loader_tls_owned)
  {
    (void)vein::release_image(self, result);
    return;
  }
  const std::uintptr_t base = static_cast<std::uintptr_t>(result.image_base_or_module);
  const auto ntdll = reinterpret_cast<std::uintptr_t>(::GetModuleHandleW(L"ntdll.dll"));
  check(ntdll != 0, "ntdll base available for the fake gate");
  result.loader_tls_owned = true;
  result.loader_tls_entry = 0x1000;
  result.loader_release_tls = ntdll;
  result.loader_release_prologue = 0;  // mismatches the in-memory prologue
  result.loader_ntdll_base = ntdll;
  result.loader_ntdll_size = 0x1000000;
  result.loader_aux_separate = false;

  const auto first = vein::release_image(self, result);
  check(!first.success(), "release fails at the TLS rollback step");
  check(result.import_block_freed, "import-block step is recorded before the TLS failure");
  check(!result.loader_tls_unlinked && !result.released, "failed release leaves later steps pending");
  MEMORY_BASIC_INFORMATION still{};
  const bool mapped =
      ::VirtualQuery(reinterpret_cast<void*>(base), &still, sizeof(still)) != 0 && still.State != MEM_FREE;
  check(mapped, "image stays mapped after a failed release");

  const auto second = vein::release_image(self, result);
  check(!second.success(), "retry still fails at the TLS rollback step");
  check(!result.loader_tls_unlinked && !result.released, "retry does not advance past the failed step");

  // Drop the fake TLS gate and finish the release: the image must unmap.
  result.loader_tls_owned = false;
  const auto finished = vein::release_image(self, result);
  check(finished.success(), "release completes once the failed step is skipped");
  check(result.released, "final release marks the result released");
  const bool unmapped =
      ::VirtualQuery(reinterpret_cast<void*>(base), &still, sizeof(still)) == 0 || still.State == MEM_FREE;
  check(unmapped, "image is unmapped by the completed release");
}

// M9 audit follow-up (#2): the result slot and unload block are owned by a
// scope guard for the whole injection attempt, so an error return after the
// unload block is allocated must not leak it. Exercised directly on the guard
// with a real target allocation (a forced mid-injection failure is not
// reproducible through the public API).
void test_scoped_allocation_frees_on_error()
{
  std::println("[manualmap] error-path allocation guard frees the block");
  auto self = vein::Process::open(::GetCurrentProcessId());
  check(self.success(), "self process opens for guard test");
  if (!self)
    return;
  vein::RemoteMemory mem(self.value());
  auto alloc = mem.allocate(0, 0x100, PAGE_READWRITE);
  check(alloc.success(), "guard test block allocates");
  if (!alloc)
    return;
  const std::uintptr_t block = alloc.value();
  {
    vein::detail::ScopedRemoteAllocation guard(mem);
    guard.adopt(block);
  }
  MEMORY_BASIC_INFORMATION after{};
  const bool freed =
      ::VirtualQuery(reinterpret_cast<void*>(block), &after, sizeof(after)) == 0 || after.State == MEM_FREE;
  check(freed, "scope guard frees an owned block on exit");

  // release() transfers ownership: the guard must not free it.
  auto alloc2 = mem.allocate(0, 0x100, PAGE_READWRITE);
  check(alloc2.success(), "second guard test block allocates");
  if (alloc2)
  {
    std::uintptr_t transferred = 0;
    {
      vein::detail::ScopedRemoteAllocation guard(mem);
      guard.adopt(alloc2.value());
      transferred = guard.release();
    }
    check(transferred == alloc2.value(), "release() returns the owned address");
    MEMORY_BASIC_INFORMATION still{};
    const bool resident =
        ::VirtualQuery(reinterpret_cast<void*>(transferred), &still, sizeof(still)) != 0 && still.State != MEM_FREE;
    check(resident, "released block stays allocated");
    (void)mem.free(transferred);
  }
}

void test_manual_map_dllmain_false(vein::Process& self)
{
  std::println("[manualmap] DllMain FALSE fails at DllMain stage");
  const auto path = exe_dir() / "vein_fixture_fail.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fail fixture image loads");
  if (!img)
    return;
  // M9 C4 (P1-2): the fixture imports version.dll, which this process does
  // not have loaded. The failed map must free it again (and must never touch a
  // module that was already loaded).
  const bool version_before = ::GetModuleHandleW(L"version.dll") != nullptr;
  auto res = inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
  check(!res.success(), "ManualMap(FALSE DllMain) fails");
  if (!res)
  {
    std::println("    error: {} (stage {} nt 0x{:08X})", res.error().message, static_cast<unsigned>(res.error().stage),
                 static_cast<unsigned>(res.error().nt_status));
    check(res.error().stage == vein::MapStage::DllMain, "failure stage == DllMain");
    check(res.error().message.find("imports and exception table rolled back") != std::string::npos,
          "failure message reports the import/exception rollback");
    const bool version_after = ::GetModuleHandleW(L"version.dll") != nullptr;
    check(version_after == version_before, "dependency loaded by Imports is freed on failure");
  }
  check(loader_lock_released(exe_dir() / "vein_fixture_native.dll"), "loader lock released after failed ManualMap");
}

// M9.6/M9 C3: DllMain FALSE with a TLS directory. Loader-owned TLS is adopted
// before the failing DllMain, so the host must undo it: with a verified
// releaser the node is rolled back and the image freed (LdrpTlsList returns to
// baseline); without one the message must name the intentional leak. Either
// way the loader lock stays free and the target stays healthy.
void test_manual_map_dllmain_false_tls(vein::Process& self)
{
  std::println("[manualmap] DllMain FALSE with TLS (rollback on failure)");
  const auto path = exe_dir() / "vein_fixture_fail_tls.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fail-tls fixture image loads");
  if (!img)
    return;
  const auto tls_head = loader_tls_list_head();
  const int baseline = tls_node_count(tls_head);
  auto res = inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
  check(!res.success(), "ManualMap(FALSE DllMain + TLS) fails");
  if (res)
    return;
  const auto& err = res.error();
  std::println("    error: {} (stage {} nt 0x{:08X})", err.message, static_cast<unsigned>(err.stage),
               static_cast<unsigned>(err.nt_status));
  check(err.stage == vein::MapStage::DllMain, "failure stage == DllMain (TLS fixture)");
  const bool rolled_back = err.message.find("loader-owned TLS node rolled back") != std::string::npos;
  const bool leaked = err.message.find("loader-owned TLS adopted") != std::string::npos;
  check(rolled_back || leaked, "failure message names the loader-owned TLS outcome");
  if (rolled_back && baseline >= 0)
    check(tls_node_count(tls_head) == baseline, "C3: failed map leaves LdrpTlsList at baseline");
  check(loader_lock_released(exe_dir() / "vein_fixture_native.dll"), "loader lock released after failed TLS ManualMap");
  // The target must still be healthy: a normal load into this process works
  // (the fail fixture itself returns FALSE from DllMain, so use the healthy one).
  auto healthy = vein::Image::load_file(exe_dir() / "vein_fixture_native.dll");
  if (healthy)
  {
    auto lib =
        inject_test(self, healthy.value(), vein::InjectionType::LoadLibraryX, vein::ExecutionType::NtCreateThreadEx);
    check(lib.success(), "LoadLibraryW still works after rolled-back failure");
  }
}

void test_manual_map_seh(vein::Process& self)
{
  std::println("[manualmap] SEH probe fixture");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;

  // Sanity: the fixture's SEH probe works when normally loaded.
  {
    auto res = inject_test(self, img.value(), vein::InjectionType::LoadLibraryX, vein::ExecutionType::NtCreateThreadEx);
    check(res.success(), "LoadLibraryX fixture load succeeds");
    if (res)
    {
      const auto mod = reinterpret_cast<HMODULE>(res.value().image_base_or_module);
      const auto fn = reinterpret_cast<FnU32>(::GetProcAddress(mod, "seh_probe_value"));
      check(fn != nullptr && fn() == 0x5E4A5E4Au, "seh_probe_value() == 0x5E4A5E4A (loader)");
      ::FreeLibrary(mod);
    }
  }

  // ManualMap: x64 uses RtlAddFunctionTable; x86 exercises frame-based SEH.
  {
    auto res = inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
    check(res.success(), "ManualMap inject succeeds");
    if (!res)
    {
      if (res.error().message.size() > 0)
        std::println("    error: {} (code {} stage {} nt 0x{:08X})", res.error().message,
                     static_cast<unsigned>(res.error().code), static_cast<unsigned>(res.error().stage),
                     static_cast<unsigned>(res.error().nt_status));
      return;
    }
    const std::uintptr_t base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
    const std::uint32_t seh_rva = resolve_export_rva(img.value(), "seh_probe_value");
    check(seh_rva != 0, "export seh_probe_value RVA resolves");
    if (seh_rva != 0)
    {
      const auto fn = reinterpret_cast<FnU32>(base + seh_rva);
      check(fn() == 0x5E4A5E4Au, "seh_probe_value() == 0x5E4A5E4A (mapped)");
    }
    // M9.6 two-path placement: only a result without loader-owned TLS may be
    // released by this host (rollback for loader-owned TLS is deferred).
    if (res.value().loader_tls_owned)
    {
      check(vein::release_image(self, res.value()).success(), "SEH mapped image rolls back loader-owned TLS");
    }
    else if (vein::release_image(self, res.value()).success())
    {
      check(true, "mapped image released");
    }
    else
    {
      check(false, "mapped image release succeeds");
    }
  }
}

// M9.7: real cross-arch ManualMap SEH check. Spawns the opposite-arch
// target helper, injects the matching-arch fixture DLL into it, then runs the
// fixture's `seh_probe_remote` export on a target thread via BasicExecution.
// On x64 this relies on the mapped image's RUNTIME_FUNCTION table
// (RtlAddFunctionTable); on x86 it exercises frame-based SEH dispatch. This
// is the regression that the old self-injection test could not cover across
// the WOW64 boundary.
void test_seh_cross_arch_target()
{
  // M9.7 targets the x64 host -> x86 target direction (the one Windows
  // supports: a WOW64 host can create threads in an x86 target). The reverse
  // direction is blocked by the OS itself -- a WOW64 (x86) host cannot create
  // a thread in a native x64 process (NtCreateThreadEx returns
  // STATUS_ACCESS_DENIED / 0xC0000022) -- so there is nothing to exercise
  // there; record the skip instead of failing on a platform limitation.
#if !defined(_M_X64)
  std::println("[manualmap] cross-arch SEH target: skipped on x86 host "
               "(WOW64 cannot create threads in an x64 target)");
  return;
#endif
  const char* target_name = "vein_target_x86.exe";
  const char* fixture_name = "vein_fixture_x86.dll";
  std::println("[manualmap] cross-arch SEH target ({} -> {})", target_name, fixture_name);
  const auto target_path = exe_dir() / target_name;
  const auto fixture_path = exe_dir() / fixture_name;
  if (!std::filesystem::exists(target_path) || !std::filesystem::exists(fixture_path))
  {
    std::println("  [skip] target/fixture not present in build tree");
    return;
  }
  auto img = vein::Image::load_file(fixture_path);
  check(img.success(), "cross SEH fixture image loads");
  if (!img)
    return;

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};
  std::wstring cmd = target_path.wstring();
  if (!::CreateProcessW(target_path.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi))
  {
    check(false, "cross SEH target process starts");
    return;
  }
  ::CloseHandle(pi.hThread);
  check(true, "cross SEH target process starts");
  // Wait briefly for the target to initialize before injecting.
  ::Sleep(200);

  auto proc = vein::Process::open(pi.dwProcessId);
  check(proc.success(), "cross SEH target process opens");
  if (proc)
  {
    check(proc.value().arch() == img.value().arch(), "cross SEH target arch matches fixture arch");
    auto res =
        inject_test(proc.value(), img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
    check(res.success(), "cross SEH ManualMap inject succeeds");
    if (res)
    {
      const std::uint32_t seh_rva = resolve_export_rva(img.value(), "seh_probe_remote");
      check(seh_rva != 0, "cross SEH export seh_probe_remote RVA resolves");
      if (seh_rva != 0)
      {
        const std::uint64_t remote_fn = static_cast<std::uint64_t>(res.value().image_base_or_module) + seh_rva;
        vein::Options opts{};
        opts.timeout = std::chrono::milliseconds(5000);
        vein::remote::RemoteExecutor executor(proc.value());
        auto outcome =
            executor.execute(vein::remote::ExecutionMethod::NtCreateThreadEx, img.value().arch(), remote_fn, 0u, opts);
        check(outcome.success(), "cross SEH remote call executes");
        if (outcome)
        {
          std::println("    cross SEH remote result=0x{:X}", static_cast<unsigned long long>(outcome.value().result));
          check(outcome.value().result == 0x5E4A5E4Au, "cross SEH probe handled exception on target (0x5E4A5E4A)");
        }
        else
        {
          std::println("    error: {} (code {} nt 0x{:08X})", outcome.error().message,
                       static_cast<unsigned>(outcome.error().code), static_cast<unsigned>(outcome.error().nt_status));
        }
      }
    }
    else if (res.error().message.size() > 0)
    {
      std::println("    error: {} (code {} stage {} nt 0x{:08X})", res.error().message,
                   static_cast<unsigned>(res.error().code), static_cast<unsigned>(res.error().stage),
                   static_cast<unsigned>(res.error().nt_status));
    }
  }
  ::TerminateProcess(pi.hProcess, 0);
  ::WaitForSingleObject(pi.hProcess, 5000);
  ::CloseHandle(pi.hProcess);
}

// M10: InjectionParam user data + user-defined log + ManualMap option bits.
// Verifies that `user_data` reaches DllMain's lpReserved in the target, that
// the host log callback receives stage/result messages with the caller's
// context pointer, and that DefaultManualMapOptions-equivalent bits drive the
// same pipeline (MapFromMemory copy path, CleanDataDir off keeps the import
// directory, NoRunDllMain skips DllMain but still maps).
void test_injection_param(vein::Process& self)
{
  std::println("[params] InjectionParam user_data + log + option bits");
  const auto path = exe_dir() / "vein_fixture_native.dll";

  // 1) user_data -> lpReserved + log callback captures a terminal message.
  // Built with the aggregate single-call API: vein::inject(param).
  {
    auto img = vein::Image::load_file(path);
    check(img.success(), "params fixture image loads");
    if (!img)
      return;
    std::vector<std::string> messages;
    std::size_t callback_context = 0;
    vein::InjectionParam param{
        .pid = 0,
        .process = &self,
        .image = img.value(),
        .method = vein::InjectionType::ManualMap,
        .execution_type = vein::ExecutionType::NtCreateThreadEx,
        .user_data = 0xFEEDFACEu,
        .log =
            [&](vein::LogLevel level, std::string_view text, void* ctx) {
              messages.emplace_back(text);
              if (ctx == &callback_context)
                ++callback_context;
              (void)level;
            },
        .log_context = &callback_context,
    };
    auto res = vein::inject(param);
    check(res.success(), "ManualMap with InjectionParam succeeds");
    if (res)
    {
      const std::uintptr_t base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
      const std::uint32_t rva = resolve_export_rva(img.value(), "dllmain_reserved_value");
      if (rva != 0)
      {
        const auto fn = reinterpret_cast<std::uintptr_t(__stdcall*)()>(base + rva);
        const std::uintptr_t got_reserved = fn();
        if (got_reserved != 0xFEEDFACEu)
          std::println("    dllmain_reserved_value=0x{:X}", static_cast<unsigned long long>(got_reserved));
        check(got_reserved == 0xFEEDFACEu, "DllMain lpReserved == user_data (0xFEEDFACE)");
      }
      check(!messages.empty(), "user log callback received messages");
      check(callback_context > 0, "log callback received the caller log_context");
      bool saw_complete = false;
      for (const auto& m : messages)
        if (m.find("ManualMap complete") != std::string::npos)
          saw_complete = true;
      check(saw_complete, "log contains ManualMap completion message");

      // Parameter-less user macros: VEIN_LOG / VEIN_LOG_ERROR format with
      // std::format and reach the global sink when no inject() scope is active.
      std::vector<std::string> global_messages;
      vein::set_global_log_sink([&](vein::LogLevel level, std::string_view text, void*) {
        global_messages.push_back(std::format("{}:{}", static_cast<int>(level), text));
      });
      VEIN_LOG("Log {}", 1);
      VEIN_LOG_ERROR("This Error {}", 42);
      vein::set_global_log_sink(nullptr);
      check(global_messages.size() == 2, "VEIN_LOG/VEIN_LOG_ERROR reach the global sink");
      check(!global_messages.empty() && global_messages[0] == "2:Log 1",
            "VEIN_LOG formats Info message with std::format");
      check(global_messages.size() > 1 && global_messages[1] == "4:This Error 42",
            "VEIN_LOG_ERROR formats Error message with std::format");
      (void)vein::release_image(self, res.value());
    }
    else
      std::println("    error: {} (code {})", res.error().message, static_cast<unsigned>(res.error().code));
  }

  // 1b) PID overload of inject(param) + alias fields `injection_type` /
  // `execution_type` (LoadLibraryX).
  {
    auto img = vein::Image::load_file(path);
    check(img.success(), "params fixture image reloads for pid overload");
    if (!img)
      return;
    vein::InjectionParam param{
        .pid = ::GetCurrentProcessId(),
        .image = img.value(),
        .injection_type = vein::InjectionType::LoadLibraryX,
        .execution_type = vein::ExecutionType::NtCreateThreadEx,
        .timeout = std::chrono::milliseconds{5000},
    };
    auto res = vein::inject(param);
    check(res.success(), "inject(param) PID overload LoadLibraryX succeeds");
    if (res)
      check(res.value().image_base_or_module != 0, "LoadLibraryX via inject(param) returned a module");
  }

  // Fluent API parity: builder fields flow through the same single-call
  // validation and injection path.
  {
    auto img = vein::Image::load_file(path);
    check(img.success(), "fluent fixture image loads");
    if (!img)
      return;
    auto res = vein::InjectionBuilder{}
                   .process(self)
                   .image(img.value())
                   .method(vein::InjectionType::ManualMap)
                   .execution_type(vein::ExecutionType::NtCreateThreadEx)
                   .timeout(std::chrono::milliseconds{5000})
                   .inject();
    check(res.success(), "fluent ManualMap API succeeds");
    if (res)
      check(vein::release_image(self, res.value()).success(), "fluent ManualMap result releases");
  }

  // 1c) Missing target (.pid == 0 and .process == nullptr) is rejected.
  {
    auto img = vein::Image::load_file(path);
    if (!img)
      return;
    vein::InjectionParam param{};
    param.image = img.value();
    param.method = vein::InjectionType::LoadLibraryX;
    auto res = vein::inject(param);
    check(!res.success() && res.error().code == vein::ErrorCode::InvalidArgument,
          "inject(param) without pid/process rejected");
  }

  // 2) MapFromMemory forces the private allocate+copy path.
  {
    auto img = vein::Image::load_file(path);
    check(img.success(), "params fixture image reloads");
    if (!img)
      return;
    vein::InjectionParam param{
        .process = &self,
        .image = img.value(),
        .method = vein::InjectionType::ManualMap,
        .options = vein::kDefaultManualMapOptions | vein::make_options(vein::ManualMapOptions::MapFromMemory),
    };
    auto res = vein::inject(param);
    check(res.success(), "ManualMap(MapFromMemory) succeeds");
    if (res)
    {
      check(res.value().remote_alloc_kind == vein::RemoteAllocKind::PrivateAllocation,
            "MapFromMemory uses PrivateAllocation");
      (void)vein::release_image(self, res.value());
    }
  }

  // 3) CleanDataDir off keeps the import directory in the mapped header.
  {
    auto img = vein::Image::load_file(path);
    check(img.success(), "params fixture image reloads");
    if (!img)
      return;
    vein::InjectionParam param{
        .process = &self,
        .image = img.value(),
        .method = vein::InjectionType::ManualMap,
        .options = vein::unset_option(vein::kDefaultManualMapOptions, vein::ManualMapOptions::CleanDataDir),
    };
    auto res = vein::inject(param);
    check(res.success(), "ManualMap(no CleanDataDir) succeeds");
    if (res)
    {
      const std::uintptr_t base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
      // release_image refuses loader-owned results; only inspect the header.
      const auto [imp_rva, imp_size] = mapped_directory_entry(base, 1);
      check(imp_rva != 0 && imp_size != 0, "import directory preserved without CleanDataDir");
      (void)vein::release_image(self, res.value());
    }
  }

  // 4) NoRunDllMain maps the image without running DllMain.
  {
    auto img = vein::Image::load_file(path);
    check(img.success(), "params fixture image reloads");
    if (!img)
      return;
    vein::InjectionParam param{
        .process = &self,
        .image = img.value(),
        .method = vein::InjectionType::ManualMap,
        .options =
            vein::unset_option(vein::set_option(vein::kDefaultManualMapOptions, vein::ManualMapOptions::NoRunDllMain),
                               vein::ManualMapOptions::CleanDataDir),
    };
    auto res = vein::inject(param);
    check(res.success(), "ManualMap(NoRunDllMain) succeeds");
    if (res)
    {
      const std::uintptr_t base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
      const std::uint32_t tag_rva = resolve_export_rva(img.value(), "dllmain_tag_value");
      if (tag_rva != 0)
      {
        const auto fn = reinterpret_cast<std::uint32_t(__stdcall*)()>(base + tag_rva);
        check(fn() == 0, "DllMain did not run (tag == 0)");
      }
      (void)vein::release_image(self, res.value());
    }
  }

  // 5) Unsupported option bits fail explicitly.
  {
    auto img = vein::Image::load_file(path);
    if (!img)
      return;
    vein::InjectionParam param{
        .process = &self,
        .image = img.value(),
        .method = vein::InjectionType::ManualMap,
        .options = vein::make_options(vein::CloakOptions::EraseHeader),
    };
    auto res = vein::inject(param);
    check(!res.success() && res.error().code == vein::ErrorCode::Unsupported,
          "cloaking option rejected with Unsupported");
  }

  // 6) ShiftModuleBase is opt-in; disabling it keeps image and allocation bases equal.
  {
    auto img = vein::Image::load_file(path);
    if (!img)
      return;
    vein::InjectionParam param{
        .process = &self,
        .image = img.value(),
        .method = vein::InjectionType::ManualMap,
        .options = vein::unset_option(vein::kDefaultManualMapOptions, vein::ManualMapOptions::ShiftModuleBase),
    };
    auto res = vein::inject(param);
    check(res.success(), "ManualMap without ShiftModuleBase succeeds");
    if (res)
    {
      check(res.value().image_base_or_module == res.value().remote_alloc_base,
            "disabled ShiftModuleBase leaves image at allocation base");
      (void)vein::release_image(self, res.value());
    }
  }
}

void test_facade_option_validation(vein::Process& self)
{
  std::println("[facade] option validation");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;

  vein::Options bad_flags{};
  bad_flags.flags = 1u;
  auto res =
      inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx, bad_flags);
  check(!res.success() && res.error().code == vein::ErrorCode::Unsupported,
        "unknown Options.flags rejected with Unsupported");

  vein::Options bad_timeout{};
  bad_timeout.timeout = std::chrono::milliseconds(-1);
  res = inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx,
                    bad_timeout);
  check(!res.success() && res.error().code == vein::ErrorCode::InvalidArgument,
        "negative timeout rejected with InvalidArgument");
}

void test_cross_arch(const char* fixture_name)
{
  std::println("[manualmap] cross-arch fixture {}", fixture_name);
  const auto path = exe_dir() / fixture_name;
  if (!std::filesystem::exists(path))
  {
    std::println("  [skip] fixture not present in build tree");
    return;
  }
  // Cross-arch target: spawn a helper of the opposite arch? The test runs
  // same-arch self-process only; cross-arch self-injection is impossible
  // (the host process IS the target). Full cross-arch coverage is exercised
  // by launching this test under the opposite-arch host in CI; here we at
  // least validate the image parses and arch detection reports it.
  auto img = vein::Image::load_file(path);
  check(img.success(), "cross fixture image loads");
  if (!img)
    return;
  std::println("  [ok] cross fixture arch detected: {}", static_cast<unsigned>(img.value().arch()));
  // Attempt injection into self must fail with ArchMismatch (proves the
  // cross guard works in both directions).
  auto self = vein::Process::open(::GetCurrentProcessId());
  check(self.success(), "self process opens");
  if (!self)
    return;
  auto res =
      inject_test(self.value(), img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
  check(!res.success() && res.error().code == vein::ErrorCode::ArchMismatch,
        "cross-arch self-injection rejected with ArchMismatch");
}

}  // namespace

namespace
{

std::uint32_t g_main_tid = 0;

// VEH: log heap-fastfail (0xC0000374) with a backtrace only; pass everything
// else through.
LONG WINAPI veh_first(EXCEPTION_POINTERS* ep)
{
  const auto& rec = *ep->ExceptionRecord;
  if (rec.ExceptionCode != 0xC0000374u)
    return EXCEPTION_CONTINUE_SEARCH;
  void* bt_frames[16]{};
  const USHORT bt_count = ::RtlCaptureStackBackTrace(0, 16, bt_frames, nullptr);
  MEMORY_BASIC_INFORMATION mbi{};
  ::VirtualQuery(rec.ExceptionAddress, &mbi, sizeof(mbi));
  std::println(stderr, "[test-veh] code=0x{:08X} addr={} alloc_base={} off={:x} tid={} main_tid={}", rec.ExceptionCode,
               rec.ExceptionAddress, mbi.AllocationBase,
               static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(rec.ExceptionAddress) -
                                               reinterpret_cast<std::uintptr_t>(mbi.AllocationBase)),
               ::GetCurrentThreadId(), g_main_tid);
  if (bt_count > 0)
  {
    std::print(stderr, "[test-veh] bt ({}):", bt_count);
    for (USHORT i = 0; i < bt_count; ++i)
      std::print(stderr, " {}", bt_frames[i]);
    std::println(stderr, "");
  }
  std::fflush(stderr);
  return EXCEPTION_CONTINUE_SEARCH;
}

}  // namespace

int main(int argc, char** argv)
{
  ::SetUnhandledExceptionFilter([](EXCEPTION_POINTERS* ep) -> LONG {
#if defined(_M_X64)
    std::println(stderr, "[unhandled] code=0x{:08X} addr={} rip={:x} rsp={:x} tid={}",
                 ep->ExceptionRecord->ExceptionCode, ep->ExceptionRecord->ExceptionAddress,
                 static_cast<unsigned long long>(ep->ContextRecord->Rip),
                 static_cast<unsigned long long>(ep->ContextRecord->Rsp), ::GetCurrentThreadId());
#else
    std::println(stderr, "[unhandled] code=0x{:08X} addr={} eip={:x} esp={:x} tid={}",
                 ep->ExceptionRecord->ExceptionCode, ep->ExceptionRecord->ExceptionAddress,
                 static_cast<unsigned long>(ep->ContextRecord->Eip), static_cast<unsigned long>(ep->ContextRecord->Esp),
                 ::GetCurrentThreadId());
#endif
    std::fflush(stderr);
    return EXCEPTION_CONTINUE_SEARCH;
  });
  g_main_tid = ::GetCurrentThreadId();
  (void)::AddVectoredExceptionHandler(1, &veh_first);
  const std::string only = argc > 1 ? argv[1] : "";
  auto self = vein::Process::open(::GetCurrentProcessId());
  if (!self)
  {
    std::println("FAIL: self process open failed");
    return 1;
  }

  if (only == "loader" || only.empty())
    test_loader_variants(self.value());
  if (only == "ll" || only.empty())
    test_load_library_x(self.value());
  if (only == "mm" || only.empty())
    test_manual_map_same_arch(self.value());
  if (only == "mmf" || only.empty())
    test_manual_map_dllmain_false(self.value());
  if (only == "cleanup" || only.empty())
    test_cleanup_failure_keeps_ownership();
  if (only == "guard" || only.empty())
    test_scoped_allocation_frees_on_error();
  if (only == "retry" || only.empty())
    test_release_retry_after_partial_failure(self.value());
  if (only == "mmhijack" || only.empty())
  {
    test_manual_map_thread_hijack(self.value(), false);
    test_manual_map_thread_hijack(self.value(), true);
  }
  if (only == "mmft" || only.empty())
    test_manual_map_dllmain_false_tls(self.value());
  if (only == "fallback" || only.empty())
    test_manual_map_copy_fallback(self.value());
  if (only == "options" || only.empty())
    test_manual_map_option_gates(self.value());
  if (only == "cleantls" || only.empty())
    test_manual_map_clean_tls_directory(self.value());
  if (only == "shift" || only.empty())
  {
    test_manual_map_shift(self.value());
  }
  if (only == "facade" || only.empty())
    test_facade_option_validation(self.value());
  if (only == "params" || only.empty())
    test_injection_param(self.value());
  if (only == "seh" || only.empty())
    test_manual_map_seh(self.value());
  if (only == "crossseh" || only.empty())
    test_seh_cross_arch_target();
  if (only == "cross" || only.empty())
  {
#if defined(_M_X64)
    test_cross_arch("vein_fixture_x86.dll");
#else
    test_cross_arch("vein_fixture_x64.dll");
#endif
  }

  if (g_failures == 0)
    std::println("manual_map_test: PASS");
  else
    std::println("manual_map_test: FAIL ({})", g_failures);
  return g_failures == 0 ? 0 : 1;
}
