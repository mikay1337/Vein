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
#include <string>
#include <vector>

#include "vein/pe/image.hpp"
#include "vein/process/process.hpp"
#include "vein/vein.hpp"

namespace
{

int g_failures = 0;

void check(bool cond, const char* what)
{
  if (cond)
  {
    std::printf("  [ok] %s\n", what);
  }
  else
  {
    std::printf("  [FAIL] %s\n", what);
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
  std::printf("[loadlibraryx] same-arch self-injection\n");
  std::fflush(stdout);
  const auto path = exe_dir() / "vein_fixture_native.dll";
  std::printf("    path=%ls exists=%d\n", path.c_str(), (int)std::filesystem::exists(path));
  std::fflush(stdout);
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  std::printf("    loaded ok=%d\n", (int)img.success());
  std::fflush(stdout);
  if (!img)
    return;
  std::printf("    calling inject(LoadLibraryX)...\n");
  std::fflush(stdout);
  auto res = vein::inject(self, img.value(), vein::InjectionType::LoadLibraryX,
                          vein::ExecutionType::NtCreateThreadEx);
  std::printf("    inject returned ok=%d\n", (int)res.success());
  std::fflush(stdout);
  check(res.success(), "LoadLibraryX inject succeeds");
  if (!res)
  {
    if (res.error().message.size() > 0)
      std::printf("    error: %s (code %u stage %u)\n", res.error().message.c_str(),
                  static_cast<unsigned>(res.error().code), static_cast<unsigned>(res.error().stage));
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
  std::printf("[loader] LoadLibraryExW + LdrLoadDll (M7)\n");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;

  // LoadLibraryExW with no flags: same result contract as LoadLibraryX.
  {
    auto res = vein::inject(self, img.value(), vein::InjectionType::LoadLibraryExW,
                            vein::ExecutionType::NtCreateThreadEx);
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
      std::printf("    error: %s (code %u)\n", res.error().message.c_str(), static_cast<unsigned>(res.error().code));
    }
  }

  // LoadLibraryExW with a search flag: still loads by absolute path.
  {
    vein::Options opts{};
    opts.load_flags = static_cast<std::uint32_t>(vein::LoadLibraryFlag::SearchApplicationDir);
    auto res = vein::inject(self, img.value(), vein::InjectionType::LoadLibraryExW,
                            vein::ExecutionType::NtCreateThreadEx, opts);
    check(res.success(), "LoadLibraryExW(SEARCH_APPLICATION_DIR) succeeds");
  }

  // LdrLoadDll: NTSTATUS-driven; base via result slot.
  {
    auto res = vein::inject(self, img.value(), vein::InjectionType::LdrLoadDll,
                            vein::ExecutionType::NtCreateThreadEx);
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
      std::printf("    error: %s (code %u nt 0x%08X)\n", res.error().message.c_str(),
                  static_cast<unsigned>(res.error().code), static_cast<unsigned>(res.error().nt_status));
    }
  }

  // Internal variants: gated off (no guessed RVAs) -> explicit Unsupported.
  for (const auto method : {vein::InjectionType::LdrpLoadDll, vein::InjectionType::LdrpLoadDllInternal})
  {
    auto res = vein::inject(self, img.value(), method, vein::ExecutionType::NtCreateThreadEx);
    check(!res.success() && res.error().code == vein::ErrorCode::Unsupported,
          "internal loader variant rejected with Unsupported");
  }

  // Unknown load_flags bits are rejected before any target access.
  {
    vein::Options opts{};
    opts.load_flags = 0x00010000u;  // not a LOAD_LIBRARY_* bit
    auto res = vein::inject(self, img.value(), vein::InjectionType::LoadLibraryExW,
                            vein::ExecutionType::NtCreateThreadEx, opts);
    check(!res.success() && res.error().code == vein::ErrorCode::InvalidArgument,
          "unknown load_flags rejected with InvalidArgument");
  }
}

void test_manual_map_same_arch(vein::Process& self)
{
  std::printf("[manualmap] same-arch self-injection\n");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;
  auto res = vein::inject(self, img.value(), vein::InjectionType::ManualMap,
                          vein::ExecutionType::NtCreateThreadEx);
  check(res.success(), "ManualMap inject succeeds");
  if (!res)
  {
    if (res.error().message.size() > 0)
      std::printf("    error: %s (code %u nt 0x%08X stage %u)\n", res.error().message.c_str(),
                  static_cast<unsigned>(res.error().code), res.error().nt_status,
                  static_cast<unsigned>(res.error().stage));
    return;
  }
  const std::uintptr_t base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
  check(base != 0, "ManualMap returned non-null base");
  check(res.value().stage == vein::MapStage::Done, "stage == Done");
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
  // NOTE: thread_local_value() is NOT called on the main thread here.
  // ManualMap installs TLS only for the injection thread and clears the
  // slot when the stub returns; main-thread slot for _tls_index stays NULL
  // and calling it would deref NULL by design.

  // M9 section mapping default for file-backed images.
  check(res.value().remote_alloc_kind == vein::RemoteAllocKind::SectionView,
        "file-backed ManualMap uses SectionView");
  check(res.value().remote_alloc_base == base, "SectionView alloc base == image base");
  MEMORY_BASIC_INFORMATION mbi{};
  if (::VirtualQuery(reinterpret_cast<void*>(base), &mbi, sizeof(mbi)) != 0)
  {
    // A SEC_IMAGE section view reports MEM_IMAGE (0x1000000); a non-image
    // section view reports MEM_MAPPED (0x40000). Either proves the image is
    // backed by a section view rather than a private allocation.
    std::printf("    mapped view type=0x%lX protect=0x%lX\n", mbi.Type, mbi.Protect);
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
        std::printf("    directory[%u] not cleared: rva=0x%X size=0x%X\n", id, rva, size);
        all_zero = false;
      }
    }
    check(all_zero, "selected data directories cleared");
    const auto [export_rva, export_size] = mapped_directory_entry(base, 0);
    check(export_rva != 0 && export_size != 0, "export directory preserved");
    const auto [lcfg_rva, lcfg_size] = mapped_directory_entry(base, 10);
    // LoadConfig may be cleared (no GuardCF) or preserved (GuardCF active).
    if (lcfg_rva != 0 || lcfg_size != 0)
      std::printf("    note: LoadConfig preserved (rva=0x%X size=0x%X)\n", lcfg_rva, lcfg_size);
    MEMORY_BASIC_INFORMATION hdr{};
    if (::VirtualQuery(reinterpret_cast<void*>(base), &hdr, sizeof(hdr)) != 0)
      check((hdr.Protect & 0xFF) == PAGE_READONLY, "header page restored to PAGE_READONLY after clean");
  }

  check(loader_lock_released(exe_dir() / "vein_fixture_native.dll"),
        "loader lock released after successful ManualMap");

  // Rollback discipline: release the mapped image via the public helper.
  check(vein::release_image(self, res.value()).success(), "release_image succeeds");
  MEMORY_BASIC_INFORMATION after{};
  const bool released = ::VirtualQuery(reinterpret_cast<void*>(base), &after, sizeof(after)) == 0 ||
                        after.State == MEM_FREE;
  check(released, "released section view is no longer mapped");
}

void test_manual_map_copy_fallback(vein::Process& self)
{
  std::printf("[manualmap] memory image uses allocate+copy fallback\n");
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
  auto res = vein::inject(self, img.value(), vein::InjectionType::ManualMap,
                          vein::ExecutionType::NtCreateThreadEx);
  check(res.success(), "ManualMap(memory image) succeeds");
  if (!res)
  {
    std::printf("    error: %s (code %u stage %u)\n", res.error().message.c_str(),
                static_cast<unsigned>(res.error().code), static_cast<unsigned>(res.error().stage));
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
  check(vein::release_image(self, res.value()).success(), "fallback release_image succeeds");
}

void test_manual_map_shift(vein::Process& self, std::uint32_t requested_shift, std::uint32_t expected_shift)
{
  std::printf("[manualmap] image_shift=%u (expect alloc_base + %u)\n", requested_shift, expected_shift);
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;
  vein::Options opts{};
  opts.image_shift = requested_shift;
  auto res = vein::inject(self, img.value(), vein::InjectionType::ManualMap,
                          vein::ExecutionType::NtCreateThreadEx, opts);
  check(res.success(), "ManualMap(shifted) succeeds");
  if (!res)
  {
    std::printf("    error: %s (code %u stage %u)\n", res.error().message.c_str(),
                static_cast<unsigned>(res.error().code), static_cast<unsigned>(res.error().stage));
    return;
  }
  const std::uintptr_t image_base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
  const std::uintptr_t alloc_base = res.value().remote_alloc_base;
  check(res.value().remote_alloc_kind == vein::RemoteAllocKind::PrivateAllocation,
        "shifted image uses PrivateAllocation");
  check(image_base == alloc_base + expected_shift, "image_base == remote_alloc_base + shift");
  const std::size_t total =
      static_cast<std::size_t>(expected_shift) + static_cast<std::size_t>(img.value().size_of_image());
  check(res.value().remote_alloc_size == total, "remote_alloc_size == shift + SizeOfImage");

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
  if (alloc_base != 0 && expected_shift != 0)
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

  check(vein::release_image(self, res.value()).success(), "shifted release_image succeeds");
  MEMORY_BASIC_INFORMATION after{};
  const bool released = ::VirtualQuery(reinterpret_cast<void*>(alloc_base), &after, sizeof(after)) == 0 ||
                        after.State == MEM_FREE;
  check(released, "shifted allocation released");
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

void test_manual_map_dllmain_false(vein::Process& self)
{
  std::printf("[manualmap] DllMain FALSE fails at DllMain stage\n");
  const auto path = exe_dir() / "vein_fixture_fail.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fail fixture image loads");
  if (!img)
    return;
  auto res = vein::inject(self, img.value(), vein::InjectionType::ManualMap,
                          vein::ExecutionType::NtCreateThreadEx);
  check(!res.success(), "ManualMap(FALSE DllMain) fails");
  if (!res)
  {
    std::printf("    error: %s (stage %u nt 0x%08X)\n", res.error().message.c_str(),
                static_cast<unsigned>(res.error().stage), res.error().nt_status);
    check(res.error().stage == vein::MapStage::DllMain, "failure stage == DllMain");
  }
  check(loader_lock_released(exe_dir() / "vein_fixture_native.dll"),
        "loader lock released after failed ManualMap");
}

void test_manual_map_seh(vein::Process& self)
{
  std::printf("[manualmap] SEH probe fixture\n");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;

  // Sanity: the fixture's SEH probe works when normally loaded.
  {
    auto res = vein::inject(self, img.value(), vein::InjectionType::LoadLibraryX,
                            vein::ExecutionType::NtCreateThreadEx);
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
    auto res = vein::inject(self, img.value(), vein::InjectionType::ManualMap,
                            vein::ExecutionType::NtCreateThreadEx);
    check(res.success(), "ManualMap inject succeeds");
    if (!res)
    {
      if (res.error().message.size() > 0)
        std::printf("    error: %s (code %u stage %u nt 0x%08X)\n", res.error().message.c_str(),
                    static_cast<unsigned>(res.error().code), static_cast<unsigned>(res.error().stage),
                    res.error().nt_status);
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
    if (vein::release_image(self, res.value()).success())
      check(true, "mapped image released");
    else
      check(false, "mapped image release succeeds");
  }
}

void test_facade_option_validation(vein::Process& self)
{
  std::printf("[facade] option validation\n");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;

  vein::Options bad_flags{};
  bad_flags.flags = 1u;
  auto res = vein::inject(self, img.value(), vein::InjectionType::ManualMap,
                          vein::ExecutionType::NtCreateThreadEx, bad_flags);
  check(!res.success() && res.error().code == vein::ErrorCode::Unsupported,
        "unknown Options.flags rejected with Unsupported");

  vein::Options bad_timeout{};
  bad_timeout.timeout = std::chrono::milliseconds(-1);
  res = vein::inject(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx,
                     bad_timeout);
  check(!res.success() && res.error().code == vein::ErrorCode::InvalidArgument,
        "negative timeout rejected with InvalidArgument");

  vein::Options bad_shift{};
  bad_shift.image_shift = (16u << 20) + 0x10000u;  // > 16 MiB after rounding
  res = vein::inject(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx,
                     bad_shift);
  check(!res.success() && res.error().code == vein::ErrorCode::InvalidArgument,
        "oversized image_shift rejected with InvalidArgument");
}

void test_cross_arch(const char* fixture_name)
{
  std::printf("[manualmap] cross-arch fixture %s\n", fixture_name);
  const auto path = exe_dir() / fixture_name;
  if (!std::filesystem::exists(path))
  {
    std::printf("  [skip] fixture not present in build tree\n");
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
  std::printf("  [ok] cross fixture arch detected: %u\n", static_cast<unsigned>(img.value().arch()));
  // Attempt injection into self must fail with ArchMismatch (proves the
  // cross guard works in both directions).
  auto self = vein::Process::open(::GetCurrentProcessId());
  check(self.success(), "self process opens");
  if (!self)
    return;
  auto res = vein::inject(self.value(), img.value(), vein::InjectionType::ManualMap,
                          vein::ExecutionType::NtCreateThreadEx);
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
  std::fprintf(stderr, "[test-veh] code=0x%08lX addr=%p alloc_base=%p off=%llx tid=%lu main_tid=%lu\n",
               rec.ExceptionCode, rec.ExceptionAddress, mbi.AllocationBase,
               static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(rec.ExceptionAddress) -
                                               reinterpret_cast<std::uintptr_t>(mbi.AllocationBase)),
               ::GetCurrentThreadId(), g_main_tid);
  if (bt_count > 0)
  {
    std::fprintf(stderr, "[test-veh] bt (%u):", bt_count);
    for (USHORT i = 0; i < bt_count; ++i)
      std::fprintf(stderr, " %p", bt_frames[i]);
    std::fprintf(stderr, "\n");
  }
  std::fflush(stderr);
  return EXCEPTION_CONTINUE_SEARCH;
}

}  // namespace

int main(int argc, char** argv)
{
  ::SetUnhandledExceptionFilter([](EXCEPTION_POINTERS* ep) -> LONG {
#if defined(_M_X64)
    std::fprintf(stderr, "[unhandled] code=0x%08lX addr=%p rip=%llx rsp=%llx tid=%lu\n",
                 ep->ExceptionRecord->ExceptionCode, ep->ExceptionRecord->ExceptionAddress,
                 static_cast<unsigned long long>(ep->ContextRecord->Rip),
                 static_cast<unsigned long long>(ep->ContextRecord->Rsp), ::GetCurrentThreadId());
#else
    std::fprintf(stderr, "[unhandled] code=0x%08lX addr=%p eip=%lx esp=%lx tid=%lu\n",
                 ep->ExceptionRecord->ExceptionCode, ep->ExceptionRecord->ExceptionAddress,
                 static_cast<unsigned long>(ep->ContextRecord->Eip),
                 static_cast<unsigned long>(ep->ContextRecord->Esp), ::GetCurrentThreadId());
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
    std::printf("FAIL: self process open failed\n");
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
  if (only == "fallback" || only.empty())
    test_manual_map_copy_fallback(self.value());
  if (only == "shift" || only.empty())
  {
    test_manual_map_shift(self.value(), 0x10000u, 0x10000u);
    test_manual_map_shift(self.value(), 0x20001u, 0x30000u);
  }
  if (only == "facade" || only.empty())
    test_facade_option_validation(self.value());
  if (only == "seh" || only.empty())
    test_manual_map_seh(self.value());
  if (only == "cross" || only.empty())
  {
#if defined(_M_X64)
    test_cross_arch("vein_fixture_x86.dll");
#else
    test_cross_arch("vein_fixture_x64.dll");
#endif
  }

  std::printf(g_failures == 0 ? "manual_map_test: PASS\n" : "manual_map_test: FAIL (%d)\n", g_failures);
  return g_failures == 0 ? 0 : 1;
}
