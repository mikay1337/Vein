// M6 hardening test: acceptance criteria 4, 5 and 8.
//
//   * stress: repeated ManualMap/inject into this process (count via argv[1],
//     default 100) with handle-count leak check.
//   * failure paths: empty image, non-DLL image, pid 0 / nonexistent pid,
//     truncated/mutated PE inputs must fail cleanly (no crash).
//   * RWX residue: after a successful ManualMap, scan the mapped image pages
//     and assert none is PAGE_EXECUTE_READWRITE / PAGE_EXECUTE_WRITECOPY.
//
// Run: vein_hardening_test [stress|failures|rwx|all] [iterations]

#include <Windows.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <print>
#include <string>
#include <vector>

#include "vein/loadedr/ntdll_symbols.hpp"
#include "vein/pe/image.hpp"
#include "vein/process/memory.hpp"
#include "vein/process/process.hpp"
#include "vein/vein.hpp"

namespace
{

// Test-only migration adapters route legacy-shaped test cases through the
// aggregate request API; these overloads are not part of the library header.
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

int g_failures = 0;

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
}

auto exe_dir() -> std::filesystem::path
{
  wchar_t buf[MAX_PATH];
  const DWORD len = ::GetModuleFileNameW(nullptr, buf, MAX_PATH);
  if (len == 0)
    return {};
  return std::filesystem::path(buf).parent_path();
}

auto handle_count() -> DWORD
{
  DWORD count = 0;
  ::GetProcessHandleCount(::GetCurrentProcess(), &count);
  return count;
}

// &LdrpTlsList of THIS process (0 when the ntdll PDB is unavailable). The
// stress loop adopts loader-owned TLS and releases it again, so the node count
// must return to its baseline - the direct regression check for P0-1.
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

bool region_rwx(std::uintptr_t base, std::size_t size)
{
  bool found = false;
  std::uintptr_t addr = base;
  const std::uintptr_t end = base + size;
  MEMORY_BASIC_INFORMATION mbi{};
  while (addr < end)
  {
    if (::VirtualQuery(reinterpret_cast<const void*>(addr), &mbi, sizeof(mbi)) == 0)
      break;
    const DWORD prot = mbi.Protect & 0xFF;
    if (prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY)
      found = true;
    const std::uintptr_t next = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    if (next <= addr)
      break;
    addr = next;
  }
  return found;
}

}  // namespace

void test_stress(vein::Process& self, int iterations)
{
  std::println("[stress] ManualMap x{} into self", iterations);
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  if (!img)
  {
    check(false, "fixture image loads");
    return;
  }

  const DWORD handles_before = handle_count();
  const auto tls_head = loader_tls_list_head();
  const int tls_before = tls_node_count(tls_head);
  int ok_count = 0;
  int released = 0;
  int rollback_failed = 0;
  int loader_owned = 0;
  for (int i = 0; i < iterations; ++i)
  {
    auto res = inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
    if (!res)
    {
      std::println("    iter {} FAILED: {}", i, res.error().message);
      break;
    }
    ++ok_count;
    if (res.value().loader_tls_owned)
      ++loader_owned;
    // M9 C3: every result is released. Loader-owned results first roll the
    // LdrpTlsList node back in the target; a refusal here would now be a real
    // regression (the gate published everything rollback needs), so count it
    // separately instead of accepting it.
    const auto rel = vein::release_image(self, res.value());
    if (rel.success())
      ++released;
    else if (res.value().loader_tls_owned)
    {
      ++rollback_failed;
      std::println("    iter {} rollback failed: {}", i, rel.error().message);
    }
  }
  check(ok_count == iterations, "stress iterations all succeeded");
  check(rollback_failed == 0, "every loader-owned result rolled back");
  check(released == iterations, "every stress result is released");
  if (loader_owned > 0)
    std::println("    loader-owned TLS results: {} (released after rollback)", loader_owned);
  const DWORD handles_after = handle_count();
  std::println("    handles before={} after={}", handles_before, handles_after);
  check(handles_after <= handles_before + 4, "no handle leak beyond transient noise");
  const int tls_after = tls_node_count(tls_head);
  if (tls_before >= 0)
  {
    std::println("    LdrpTlsList nodes before={} after={}", tls_before, tls_after);
    check(tls_after == tls_before, "no loader TLS node leak after stress");
  }
  else
  {
    std::println("    note: LdrpTlsList unavailable, TLS node leak not measured");
  }
}

void test_failures(vein::Process& self)
{
  std::println("[failures] invalid inputs fail cleanly");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;

  // pid 0 (host-side validation, no target access).
  {
    auto res = inject_test(0u, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
    check(!res.success(), "pid 0 rejected");
  }
  // Nonexistent pid (OpenProcess must fail, not crash).
  {
    auto res =
        inject_test(0x7FFFFFFFu, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
    check(!res.success(), "nonexistent pid rejected");
  }
  // Empty / default-constructed image.
  {
    const vein::Image empty;
    auto res = inject_test(self, empty, vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
    check(!res.success() && res.error().code == vein::ErrorCode::InvalidImage, "empty image rejected");
  }
  // Non-DLL image: the test exe itself (an EXE) must be rejected.
  {
    const auto exe_path = exe_dir() / "vein_hardening_test.exe";
    auto exe = vein::Image::load_file(exe_path);
    check(exe.success(), "exe image loads for parse");
    if (exe)
    {
      auto res = inject_test(self, exe.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
      check(!res.success() && res.error().code == vein::ErrorCode::InvalidImage, "non-DLL (EXE) image rejected");
    }
  }
  // Mutated/truncated PE inputs: parse must fail, never crash.
  // NOTE: a truncation to `size/2` may still parse if all headers/sections
  // fit in the kept prefix; only depths that cut into the headers or the
  // section table are guaranteed rejections, so those are asserted.
  {
    const auto bytes = img.value().bytes();
    bool all_rejected = true;
    // Truncations cutting into the DOS/NT headers and section table.
    for (const std::size_t cut : {std::size_t{2}, std::size_t{64}, std::size_t{0x200}})
    {
      if (cut >= bytes.size())
        continue;
      auto bad = vein::Image::from_memory(bytes.first(cut));
      if (bad.success())
      {
        std::println("    truncation to {} bytes unexpectedly accepted", cut);
        all_rejected = false;
      }
    }
    // Corrupted MZ magic.
    {
      std::vector<std::uint8_t> mut(bytes.begin(), bytes.end());
      mut[0] = 'X';
      if (vein::Image::from_memory(mut).success())
        all_rejected = false;
    }
    // Corrupted PE signature (e_lfanew at 0x3C).
    {
      std::vector<std::uint8_t> mut(bytes.begin(), bytes.end());
      const std::uint32_t e_lfanew = *reinterpret_cast<const std::uint32_t*>(mut.data() + 0x3C);
      if (e_lfanew + 4 <= mut.size())
      {
        mut[e_lfanew] = 'X';
        if (vein::Image::from_memory(mut).success())
          all_rejected = false;
      }
    }
    check(all_rejected, "truncated/corrupted PE inputs rejected");
  }
}

void test_rwx_residue(vein::Process& self)
{
  std::println("[rwx] no RWX residue after ManualMap");
  const auto path = exe_dir() / "vein_fixture_native.dll";
  auto img = vein::Image::load_file(path);
  check(img.success(), "fixture image loads");
  if (!img)
    return;

  auto res = inject_test(self, img.value(), vein::InjectionType::ManualMap, vein::ExecutionType::NtCreateThreadEx);
  check(res.success(), "ManualMap succeeds");
  if (!res)
    return;

  const std::uintptr_t base = static_cast<std::uintptr_t>(res.value().image_base_or_module);
  const std::size_t size = static_cast<std::size_t>(img.value().size_of_image());
  check(base != 0 && size != 0 && !region_rwx(base, size), "mapped image has no RWX pages");
  // M9.6 dummy loader entry must also be non-executable, whether embedded in
  // the private allocation tail or in a separate SectionView block.
  if (res.value().loader_tls_owned && res.value().remote_loader_aux_base != 0)
  {
    check(!region_rwx(res.value().remote_loader_aux_base, res.value().remote_loader_aux_size),
          "loader metadata block has no RWX pages");
    // Scan the full private allocation (image + embedded tail) too.
    if (res.value().remote_alloc_kind == vein::RemoteAllocKind::PrivateAllocation)
      check(!region_rwx(res.value().remote_alloc_base, res.value().remote_alloc_size),
            "private allocation (image + embedded tail) has no RWX pages");
  }
  if (base != 0)
    (void)vein::release_image(self, res.value());
}

int main(int argc, char** argv)
{
  const std::string only = argc > 1 ? argv[1] : "all";
  int iterations = 100;
  if (argc > 2)
  {
    const int parsed = std::atoi(argv[2]);
    if (parsed > 0)
      iterations = parsed;
  }

  auto self = vein::Process::open(::GetCurrentProcessId());
  if (!self)
  {
    std::println("FAIL: self process open failed");
    return 1;
  }

  if (only == "stress" || only == "all")
    test_stress(self.value(), iterations);
  if (only == "failures" || only == "all")
    test_failures(self.value());
  if (only == "rwx" || only == "all")
    test_rwx_residue(self.value());

  if (g_failures == 0)
    std::println("hardening_test: PASS");
  else
    std::println("hardening_test: FAIL ({})", g_failures);
  return g_failures == 0 ? 0 : 1;
}
