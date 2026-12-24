#include <Windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <vector>

#include "vein/core/result.hpp"
#include "vein/loadedr/ntdll_symbols.hpp"
#include "vein/nt/ntdll.hpp"
#include "vein/process/memory.hpp"
#include "vein/process/process.hpp"
#include "vein/process/snapshot.hpp"

namespace
{

bool test_result()
{
  auto ok = vein::Result<int>::ok(42);
  if (!ok || !ok.success() || ok.value() != 42)
    return false;

  auto err = vein::Result<int>::err(vein::ErrorCode::Timeout, "timed out");
  if (err.success() || err.error().code != vein::ErrorCode::Timeout)
    return false;

  auto void_ok = vein::Result<void>::ok();
  if (!void_ok.success())
    return false;

  auto void_err =
      vein::Result<void>::err(vein::Error{vein::ErrorCode::RemoteError, "x", -1, 5, vein::MapStage::Cookie});
  if (void_err.success() || void_err.error().stage != vein::MapStage::Cookie || void_err.error().nt_status != -1)
    return false;
  return true;
}

bool test_ntdll_resolver()
{
  const auto& ntdll = vein::nt::get_ntdll();
  if (!ntdll.valid())
    return false;
  return ntdll.query_system_information != nullptr && ntdll.read_virtual_memory != nullptr &&
         ntdll.write_virtual_memory != nullptr && ntdll.allocate_virtual_memory != nullptr &&
         ntdll.protect_virtual_memory != nullptr && ntdll.free_virtual_memory != nullptr &&
         ntdll.create_thread_ex != nullptr;
}

bool test_process_and_snapshot()
{
  const std::uint32_t pid = ::GetCurrentProcessId();
  auto process = vein::Process::open(pid);
  if (!process)
    return false;
  if (process.value().pid() != pid || !process.value().valid())
    return false;
  if (process.value().arch() == vein::Arch::Unknown)
    return false;

  // Remote memory against self: allocate, write, read back, protect, free.
  vein::RemoteMemory memory(process.value());
  auto alloc = memory.allocate(0, 0x1000, PAGE_READWRITE);
  if (!alloc)
    return false;
  const std::uintptr_t base = alloc.value();

  std::uint32_t pattern = 0xDEADBEEFu;
  if (!memory.write(base, &pattern, sizeof(pattern)))
    return false;
  std::uint32_t readback = 0;
  if (!memory.read(base, &readback, sizeof(readback)))
    return false;
  if (readback != pattern)
    return false;

  auto old_protect = memory.protect(base, 0x1000, PAGE_READONLY);
  if (!old_protect)
    return false;

  if (!memory.free(base))
    return false;

  // Snapshot must contain at least this process.
  auto snapshot = vein::ProcessesSnapshot::capture();
  if (!snapshot)
    return false;
  const auto* self = snapshot.value().find_process(pid);
  if (self == nullptr)
    return false;
  if (self->pid != pid)
    return false;
  return true;
}

bool test_rejects_bad_inputs()
{
  auto bad_pid = vein::Process::open(0);
  if (bad_pid.success())
    return false;

  auto process = vein::Process::open(::GetCurrentProcessId());
  if (!process)
    return false;
  vein::RemoteMemory memory(process.value());

  // Zero-size allocation is rejected without touching the target.
  auto zero = memory.allocate(0, 0, PAGE_READWRITE);
  if (zero.success())
    return false;

  // Null buffer with non-zero size is rejected.
  auto bad_read = memory.read(0x1000, nullptr, 16);
  if (bad_read.success())
    return false;
  auto bad_write = memory.write(0x1000, nullptr, 16);
  if (bad_write.success())
    return false;
  return true;
}

// PDB-based internal ntdll symbol resolution. The resolver is best-effort: it
// may legitimately fail (offline host, no PDB), so the only hard assertions are
// the invariants that must hold either way. When it does resolve, the two RVAs
// must match the symbols the loader-owned TLS path expects: the handler inside
// ntdll, the list head inside ntdll's data, with the handler's in-memory
// prologue readable.
bool test_ntdll_symbol_resolution()
{
  auto process = vein::Process::open(::GetCurrentProcessId());
  if (!process)
    return false;
  vein::RemoteMemory memory(process.value());

  const auto ntdll_base = reinterpret_cast<std::uintptr_t>(::GetModuleHandleW(L"ntdll.dll"));
  if (ntdll_base == 0)
    return false;

  const auto* dos = reinterpret_cast<const std::uint8_t*>(ntdll_base);
  const auto e_lfanew = *reinterpret_cast<const std::uint32_t*>(dos + 0x3C);
  const auto* nt = dos + e_lfanew;
  const std::uint32_t size_of_image = *reinterpret_cast<const std::uint32_t*>(nt + 24 + 0x38);
  if (size_of_image == 0)
    return false;

  const auto resolved = vein::loadedr::resolve_ntdll_tls_symbols(process.value(), memory, ntdll_base, size_of_image);

  // M9 C2: resolution is all-or-nothing across handler, list head AND the
  // rollback releaser. The shared gate must agree with the reported RVAs.
  const bool gate = vein::loadedr::loader_tls_gate_ready(resolved, size_of_image);

  if (resolved.handle_tls_rva == 0 && resolved.tls_list_rva == 0)
  {
    // Unresolved. Require the report to be consistent: nothing half-resolved,
    // and the rollback gate must be closed.
    std::printf("  ntdll symbols unresolved (no PDB access) - manual TLS fallback\n");
    return resolved.handle_prologue == 0 && resolved.release_tls_rva == 0 && resolved.release_prologue == 0 && !gate;
  }

  if (resolved.handle_tls_rva == 0 || resolved.tls_list_rva == 0)
    return false;
  if (resolved.handle_tls_rva >= size_of_image || resolved.tls_list_rva >= size_of_image)
    return false;
  if (resolved.handle_prologue == 0)
    return false;
  if (resolved.pdb_name.empty())
    return false;

  // C2: the releaser is resolved independently of adoption. When the PDB has
  // it, it must be inside the image with a readable prologue and the shared
  // gate must be ready; when it is missing the gate must stay closed.
  if (resolved.release_tls_rva == 0)
  {
    if (resolved.release_prologue != 0 || gate)
      return false;
  }
  else
  {
    if (resolved.release_tls_rva >= size_of_image)
      return false;
    if (resolved.release_prologue == 0)
      return false;
    if (!gate)
      return false;
  }

  // The prologue must be the bytes actually sitting at the resolved RVA.
  std::uint64_t actual = 0;
  if (!memory.read(ntdll_base + resolved.handle_tls_rva, &actual, sizeof(actual)))
    return false;
  if (actual != resolved.handle_prologue)
    return false;

  // The releaser prologue must also be the bytes actually in memory.
  if (resolved.release_tls_rva != 0)
  {
    std::uint64_t actual_release = 0;
    if (!memory.read(ntdll_base + resolved.release_tls_rva, &actual_release, sizeof(actual_release)))
      return false;
    if (actual_release != resolved.release_prologue)
      return false;
  }

  // The shared gate must refuse a deliberately bogus RVA (never rollback
  // through an unverified address) in every direction.
  {
    auto bogus = resolved;
    bogus.release_tls_rva = size_of_image + 0x1000;  // outside the image
    if (vein::loadedr::loader_tls_gate_ready(bogus, size_of_image))
      return false;
    bogus = resolved;
    bogus.release_prologue = 0;  // unreadable prologue
    if (vein::loadedr::loader_tls_gate_ready(bogus, size_of_image))
      return false;
    bogus = resolved;
    bogus.handle_tls_rva = 0;  // adoption path gone
    if (vein::loadedr::loader_tls_gate_ready(bogus, size_of_image))
      return false;
    bogus = resolved;
    bogus.tls_list_rva = size_of_image;  // list head outside the image
    if (vein::loadedr::loader_tls_gate_ready(bogus, size_of_image))
      return false;
  }

  // The list head must be a readable, non-zero LIST_ENTRY link.
  std::uintptr_t link = 0;
  if (!memory.read(ntdll_base + resolved.tls_list_rva, &link, sizeof(link)) || link == 0)
    return false;

  std::printf("  ntdll symbols: handle=0x%X list=0x%X release=0x%X pdb=%s age=%u\n", resolved.handle_tls_rva,
              resolved.tls_list_rva, resolved.release_tls_rva, resolved.pdb_name.c_str(), resolved.pdb_age);
  return true;
}

// P1-6: a cached/downloaded PDB is only trusted after the RSDS identity the
// target reported has been checked against the file. This pins the validator:
// the real cached PDB matches, a wrong GUID does not, and a truncated file
// never does. Keeping it a pure file check avoids corrupting the shared symbol
// cache that parallel test binaries also read.
bool test_pdb_identity_validation()
{
#if VEIN_ENABLE_PEPDB
  auto process = vein::Process::open(::GetCurrentProcessId());
  if (!process)
    return false;
  vein::RemoteMemory memory(process.value());
  const auto ntdll_base = reinterpret_cast<std::uintptr_t>(::GetModuleHandleW(L"ntdll.dll"));
  if (ntdll_base == 0)
    return false;
  const auto* dos = reinterpret_cast<const std::uint8_t*>(ntdll_base);
  const auto e_lfanew = *reinterpret_cast<const std::uint32_t*>(dos + 0x3C);
  const auto size_of_image = *reinterpret_cast<const std::uint32_t*>(dos + e_lfanew + 24 + 0x38);
  const auto resolved =
      vein::loadedr::resolve_ntdll_tls_symbols(process.value(), memory, ntdll_base, size_of_image);
  bool guid_known = false;
  for (const auto byte : resolved.pdb_guid)
    guid_known = guid_known || byte != 0;
  if (resolved.pdb_name.empty() || !guid_known)
  {
    std::printf("  PDB identity validation skipped (no PDB access)\n");
    return true;
  }

  // Find the cached PDB that carries this identity.
  namespace fs = std::filesystem;
  fs::path cached;
  std::error_code ec;
  const fs::path root(vein::loadedr::symbol_cache_dir());
  if (fs::is_directory(root, ec))
  {
    for (auto it = fs::recursive_directory_iterator(root, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec))
    {
      if (!it->is_regular_file() || it->path().filename() != resolved.pdb_name)
        continue;
      if (vein::loadedr::pdb_matches_identity(it->path().string(), resolved.pdb_guid))
      {
        cached = it->path();
        break;
      }
    }
  }
  if (cached.empty())
  {
    std::printf("  PDB identity validation skipped (no matching cached PDB)\n");
    return true;
  }

  if (!vein::loadedr::pdb_matches_identity(cached.string(), resolved.pdb_guid))
    return false;
  auto wrong_guid = resolved;
  wrong_guid.pdb_guid[0] ^= 0xFF;
  if (vein::loadedr::pdb_matches_identity(cached.string(), wrong_guid.pdb_guid))
    return false;

  // Truncated copy: a partial download must never pass.
  fs::path truncated = fs::temp_directory_path() / "vein_pdb_identity_truncated.pdb";
  {
    std::FILE* in = nullptr;
    std::FILE* out = nullptr;
    if (::_wfopen_s(&in, cached.wstring().c_str(), L"rb") != 0 || in == nullptr)
      return false;
    if (::_wfopen_s(&out, truncated.wstring().c_str(), L"wb") != 0 || out == nullptr)
    {
      std::fclose(in);
      return false;
    }
    std::vector<std::uint8_t> head(512);
    const auto got = std::fread(head.data(), 1, head.size(), in);
    const bool wrote = std::fwrite(head.data(), 1, got, out) == got;
    std::fclose(in);
    std::fclose(out);
    if (!wrote)
      return false;
  }
  const bool rejected = !vein::loadedr::pdb_matches_identity(truncated.string(), resolved.pdb_guid);
  fs::remove(truncated, ec);
  if (!rejected)
    return false;
  std::printf("  PDB identity validated: %s age=%u\n", resolved.pdb_name.c_str(), resolved.pdb_age);
  return true;
#else
  return true;
#endif
}

bool test_handle_raii()
{
  HANDLE raw = ::OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, ::GetCurrentProcessId());
  if (raw == nullptr)
    return true;  // environment quirk; nothing to assert
  {
    vein::UniqueHandle handle = vein::make_unique_handle(raw);
    if (handle.get() != raw)
      return false;
  }  // handle closed here; just ensure no crash / double close semantics.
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
  run("test_result", &test_result);
  run("test_ntdll_resolver", &test_ntdll_resolver);
  run("test_process_and_snapshot", &test_process_and_snapshot);
  run("test_rejects_bad_inputs", &test_rejects_bad_inputs);
  // First resolver call in the process: the in-memory symbol cache is empty,
  // so the identity fields are populated from the PDB file itself.
  run("test_pdb_identity_validation", &test_pdb_identity_validation);
  run("test_ntdll_symbol_resolution", &test_ntdll_symbol_resolution);
  run("test_handle_raii", &test_handle_raii);
  if (!ok)
  {
    std::fprintf(stderr, "foundation_test FAILED\n");
    return 1;
  }
  std::fprintf(stdout, "foundation_test OK\n");
  return 0;
}
