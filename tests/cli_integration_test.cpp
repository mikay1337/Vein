#include <Windows.h>
#include <TlHelp32.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "tools/vein_cli/meta_cave.hpp"
#include "vein/process/memory.hpp"
#include "vein/process/process.hpp"

namespace
{

struct ScopedHandle
{
  HANDLE value{nullptr};
  ~ScopedHandle()
  {
    if (value != nullptr && value != INVALID_HANDLE_VALUE)
      ::CloseHandle(value);
  }
};

int g_failures = 0;

void check(bool condition, const char* message)
{
  if (condition)
    std::println("  [ok] {}", message);
  else
  {
    std::println("  [FAIL] {}", message);
    ++g_failures;
  }
}

auto executable_dir() -> std::filesystem::path
{
  std::wstring buffer(32768, L'\0');
  const DWORD length = ::GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
  if (length == 0 || length >= buffer.size())
    return {};
  buffer.resize(length);
  return std::filesystem::path(buffer).parent_path();
}

auto quote_argument(std::wstring_view value) -> std::wstring
{
  std::wstring out{L"\""};
  std::size_t backslashes = 0;
  for (const wchar_t ch : value)
  {
    if (ch == L'\\')
    {
      ++backslashes;
      continue;
    }
    if (ch == L'"')
    {
      out.append(backslashes * 2 + 1, L'\\');
      out.push_back(ch);
      backslashes = 0;
      continue;
    }
    out.append(backslashes, L'\\');
    backslashes = 0;
    out.push_back(ch);
  }
  out.append(backslashes * 2, L'\\');
  out.push_back(L'"');
  return out;
}

auto run_cli(const std::filesystem::path& cli, const std::wstring& arguments) -> DWORD
{
  std::wstring command = quote_argument(cli.native()) + L" " + arguments;
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION process{};
  if (!::CreateProcessW(cli.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                        cli.parent_path().c_str(), &startup, &process))
    return static_cast<DWORD>(-1);

  ::CloseHandle(process.hThread);
  const DWORD wait = ::WaitForSingleObject(process.hProcess, 30000);
  DWORD exit_code = static_cast<DWORD>(-1);
  if (wait == WAIT_OBJECT_0)
    ::GetExitCodeProcess(process.hProcess, &exit_code);
  else
    ::TerminateProcess(process.hProcess, 1);
  ::CloseHandle(process.hProcess);
  return exit_code;
}

auto target_has_module(std::uint32_t pid, std::wstring_view module_path) -> bool
{
  HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
  if (snapshot == INVALID_HANDLE_VALUE)
    return false;
  const ScopedHandle snapshot_handle{snapshot};

  MODULEENTRY32W entry{};
  entry.dwSize = sizeof(entry);
  if (!::Module32FirstW(snapshot, &entry))
    return false;
  do
  {
    if (::CompareStringOrdinal(entry.szExePath, static_cast<int>(std::wstring_view(entry.szExePath).size()),
                               module_path.data(), static_cast<int>(module_path.size()), TRUE) == CSTR_EQUAL)
      return true;
    entry.dwSize = sizeof(entry);
  } while (::Module32NextW(snapshot, &entry));
  return false;
}

auto find_module_base(std::uint32_t pid, std::wstring_view module_path) -> std::uintptr_t
{
  HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
  if (snapshot == INVALID_HANDLE_VALUE)
    return 0;
  const ScopedHandle snapshot_handle{snapshot};

  MODULEENTRY32W entry{};
  entry.dwSize = sizeof(entry);
  if (!::Module32FirstW(snapshot, &entry))
    return 0;
  do
  {
    if (::CompareStringOrdinal(entry.szExePath, static_cast<int>(std::wstring_view(entry.szExePath).size()),
                               module_path.data(), static_cast<int>(module_path.size()), TRUE) == CSTR_EQUAL)
      return reinterpret_cast<std::uintptr_t>(entry.modBaseAddr);
    entry.dwSize = sizeof(entry);
  } while (::Module32NextW(snapshot, &entry));
  return 0;
}

auto query_protection(HANDLE process, std::uintptr_t address) -> std::optional<DWORD>
{
  MEMORY_BASIC_INFORMATION info{};
  if (::VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &info, sizeof(info)) == 0)
    return std::nullopt;
  return info.Protect;
}

auto query_allocation_base(HANDLE process, std::uintptr_t address) -> std::optional<std::uintptr_t>
{
  MEMORY_BASIC_INFORMATION info{};
  if (::VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &info, sizeof(info)) == 0)
    return std::nullopt;
  return reinterpret_cast<std::uintptr_t>(info.AllocationBase);
}

auto query_state(HANDLE process, std::uintptr_t address) -> std::optional<DWORD>
{
  MEMORY_BASIC_INFORMATION info{};
  if (::VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &info, sizeof(info)) == 0)
    return std::nullopt;
  return info.State;
}

auto file_bytes(const std::filesystem::path& path) -> std::vector<std::uint8_t>
{
  std::ifstream file(path, std::ios::binary | std::ios::ate);
  if (!file)
    return {};
  const auto size = file.tellg();
  if (size <= 0)
    return {};
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  file.seekg(0, std::ios::beg);
  if (!file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size)))
    return {};
  return bytes;
}

auto equal_wstring(std::wstring_view left, std::wstring_view right) -> bool
{
  return left.size() <= static_cast<std::size_t>(std::numeric_limits<int>::max()) &&
         right.size() <= static_cast<std::size_t>(std::numeric_limits<int>::max()) &&
         ::CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

auto stored_path(const vein::cli::MetaData& record) -> std::wstring_view
{
  const std::size_t length = std::min<std::size_t>(record.path_length, vein::cli::kMetaDataPathCapacity);
  return std::wstring_view(record.path.data(), length);
}

auto make_header_only_pe() -> std::vector<std::uint8_t>
{
  std::vector<std::uint8_t> header(0x1000, 0);
  auto write_u16 = [&](std::size_t off, std::uint16_t value) {
    header[off] = static_cast<std::uint8_t>(value & 0xFFu);
    header[off + 1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
  };
  auto write_u32 = [&](std::size_t off, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i)
      header[off + i] = static_cast<std::uint8_t>((value >> (i * 8)) & 0xFFu);
  };
  header[0] = 'M';
  header[1] = 'Z';
  write_u32(0x3C, 0x80);
  header[0x80] = 'P';
  header[0x81] = 'E';
  write_u16(0x80 + 6, 1);      // NumberOfSections
  write_u16(0x80 + 20, 0xF0);  // SizeOfOptionalHeader
  const std::size_t optional = 0x80 + 24;
  write_u16(optional, 0x20B);        // PE32+
  write_u32(optional + 32, 0x1000);  // SectionAlignment
  write_u32(optional + 56, 0x2000);  // SizeOfImage
  write_u32(optional + 60, 0x1000);  // SizeOfHeaders
  const std::size_t section = optional + 0xF0;
  write_u32(section + 8, 0x1000);        // VirtualSize (fills the section extent)
  write_u32(section + 12, 0x1000);       // VirtualAddress
  write_u32(section + 16, 0x1000);       // SizeOfRawData
  write_u32(section + 36, 0x60000020u);  // RX code, non-discardable
  return header;
}

auto find_metadata(vein::Process& process, std::uintptr_t main_base)
    -> std::optional<std::vector<vein::cli::MetaDataMatch>>
{
  auto matches = vein::cli::find_all_meta_data(process, main_base);
  if (!matches)
  {
    check(false, "target metadata can be enumerated");
    return std::nullopt;
  }
  return matches.value();
}

void test_header_fallback_metadata(vein::Process& process)
{
  std::println("[cli] header fallback ManualMapInfo");
  vein::RemoteMemory memory(process);
  auto fake_pe = memory.allocate(0, 0x1000, PAGE_READWRITE);
  check(fake_pe.success(), "fake header-only target PE allocation succeeds");
  if (!fake_pe)
    return;

  const auto header = make_header_only_pe();
  check(memory.write(fake_pe.value(), header.data(), header.size()).success(), "fake PE header writes");
  auto protected_page = memory.protect(fake_pe.value(), header.size(), PAGE_READONLY);
  check(protected_page.success(), "fake PE header page becomes read-only");

  auto metadata_page = memory.allocate(0, vein::cli::kMetaDataPageSize, PAGE_READWRITE);
  check(metadata_page.success(), "fake MetaData tail page allocation succeeds");
  if (!metadata_page)
  {
    (void)memory.free(fake_pe.value());
    return;
  }

  auto content = vein::cli::content_hash_bytes(std::span<const std::uint8_t>{});
  vein::InjectionResult fake_result{};
  fake_result.image_base_or_module = fake_pe.value() + 0x1000;
  fake_result.remote_alloc_base = fake_pe.value();
  fake_result.remote_alloc_size = 0x2000;
  fake_result.stage = vein::MapStage::Done;
  fake_result.remote_alloc_kind = vein::RemoteAllocKind::PrivateAllocation;
  const auto record = vein::cli::make_meta_data(fake_result, metadata_page.value(), L"C:\\fake\\header.dll",
                                                vein::cli::MetaIdentityKind::PathAndContent, content.value(),
                                                process.pid(), process.arch());
  check(vein::cli::write_meta_data(process, metadata_page.value(), record).success(),
        "MetaData writes into an initially zero remote page");
  check(vein::cli::register_manual_map_metadata(process, fake_pe.value(), metadata_page.value()).success(),
        "register falls back to PE header slack when no section tail is available");
  const auto header_protect = query_protection(process.handle(), fake_pe.value());
  check(header_protect && (*header_protect & 0xFFu) == PAGE_READONLY,
        "PE header cave write restores the original PAGE_READONLY protection");

  auto matches = find_metadata(process, fake_pe.value());
  if (matches)
  {
    check(matches->size() == 1 && (*matches)[0].cave.kind == vein::cli::CaveKind::Header,
          "header fallback ManualMapInfo is discovered with a Header cave");
    if (!matches->empty())
    {
      const auto& match = (*matches)[0];
      check(match.metadata_address == metadata_page.value() && match.data.metadata_self == metadata_page.value(),
            "header fallback MetaData slot round-trips its address");
      check(vein::cli::clear_meta_data_slot(process, fake_pe.value(), match.cave, match.slot_index).success(),
            "header fallback ManualMapInfo slot clears");
      const auto after_clear_protect = query_protection(process.handle(), fake_pe.value());
      check(after_clear_protect && (*after_clear_protect & 0xFFu) == PAGE_READONLY,
            "slot clear restores the original PE header protection");
      std::uint64_t slot_value = 1;
      const auto slot_addr = fake_pe.value() + match.cave.rva + vein::cli::kManualMapInfoHeaderSize +
                             match.slot_index * sizeof(std::uint64_t);
      check(memory.read(slot_addr, &slot_value, sizeof(slot_value)).success() && slot_value == 0,
            "cleared header fallback slot reads back as zero");
    }
    auto after = find_metadata(process, fake_pe.value());
    check(after && after->empty(), "cleared header fallback ManualMapInfo has no live records");
  }

  (void)memory.free(metadata_page.value());
  (void)memory.free(fake_pe.value());
}

}  // namespace

auto main() -> int
{
  const auto directory = executable_dir();
  check(!directory.empty(), "test executable directory resolves");
  if (directory.empty())
    return 1;

  const auto target_path = directory / L"vein_target_native.exe";
  const auto cli_path = directory / L"vein.exe";
  const auto dll_path = directory / L"vein_fixture_native.dll";
  const auto second_dll_path = directory / L"vein_fixture_second_native.dll";
  const auto copy_dll_path = directory / L"vein_fixture_native_copy.dll";
  check(std::filesystem::exists(target_path), "native fixture target exists");
  check(std::filesystem::exists(cli_path), "static CLI executable exists beside the test");
  check(std::filesystem::exists(dll_path), "native fixture DLL exists beside the test");
  check(std::filesystem::exists(second_dll_path), "second native fixture DLL exists beside the test");
  if (!std::filesystem::exists(target_path) || !std::filesystem::exists(cli_path) ||
      !std::filesystem::exists(dll_path) || !std::filesystem::exists(second_dll_path))
    return 1;

  const auto target_bytes_before = file_bytes(target_path);
  const auto dll_bytes_before = file_bytes(dll_path);

  // Remove any stale copy from an interrupted earlier run before baselines.
  std::error_code stale_error;
  std::filesystem::remove(copy_dll_path, stale_error);

  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION target{};
  if (!::CreateProcessW(target_path.c_str(), nullptr, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                        directory.c_str(), &startup, &target))
  {
    check(false, "fixture target process starts");
    return 1;
  }
  ::CloseHandle(target.hThread);

  auto process = vein::Process::open(target.dwProcessId);
  check(process.success(), "fixture target opens through Vein");
  if (!process)
  {
    ::TerminateProcess(target.hProcess, 0);
    ::CloseHandle(target.hProcess);
    return 1;
  }
  std::uintptr_t main_base = 0;
  for (int attempt = 0; attempt < 100 && main_base == 0; ++attempt)
  {
    main_base = find_module_base(target.dwProcessId, target_path.native());
    if (main_base == 0)
      ::Sleep(50);
  }
  check(main_base != 0, "fixture target main module base resolves");

  const std::wstring target_args =
      L"-pid " + std::to_wstring(target.dwProcessId) + L" -path " + quote_argument(dll_path.native());

  // Loader-based injection and unload (existing path).
  check(run_cli(cli_path, target_args + L" -method load_library_x") == 0,
        "vein.exe loads the DLL into its dedicated PID-selected fixture target");
  check(target_has_module(target.dwProcessId, dll_path.native()),
        "fixture DLL appears in the target loader module list");
  check(run_cli(cli_path, L"-unload " + target_args) == 0,
        "vein.exe -unload releases one loader reference in the fixture target");
  check(!target_has_module(target.dwProcessId, dll_path.native()),
        "fixture DLL is absent after its last reference unloads");
  check(run_cli(cli_path, L"-unload " + target_args) != 0,
        "vein.exe -unload reports failure when the DLL is no longer loader-managed");

  // Tracked ManualMap with MetaData in the allocation tail.
  check(run_cli(cli_path, target_args + L" -method manual_map -full-memory") == 0,
        "vein.exe maps the DLL via full-memory ManualMap");
  check(!target_has_module(target.dwProcessId, dll_path.native()),
        "ManualMap image is not registered as a loader module");

  auto first_matches = main_base != 0 ? find_metadata(process.value(), main_base)
                                      : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
  check(first_matches && first_matches->size() == 1, "one ManualMap metadata entry is tracked");
  if (first_matches && first_matches->size() == 1)
  {
    const auto& match = first_matches->front();
    check(match.cave.kind == vein::cli::CaveKind::SectionWritable,
          "default cave fallback selects a writable section tail first");
    check(match.data.metadata_self == match.metadata_address &&
              match.metadata_address >= match.data.remote_alloc_base &&
              match.metadata_address + vein::cli::kMetaDataPageSize <=
                  match.data.remote_alloc_base + match.data.remote_alloc_size,
          "MetaData lives inside the mapped DLL allocation tail");
    const auto alloc_base = query_allocation_base(process.value().handle(), match.metadata_address);
    check(alloc_base && *alloc_base == static_cast<std::uintptr_t>(match.data.remote_alloc_base),
          "MetaData tail page shares the image allocation base");
    check(match.data.remote_alloc_kind == static_cast<std::uint32_t>(vein::RemoteAllocKind::PrivateAllocation),
          "tracked ManualMap uses a PrivateAllocation, never SEC_IMAGE");
    check(equal_wstring(stored_path(match.data), dll_path.native()), "MetaData stores the injected image path");
  }
  check(file_bytes(target_path) == target_bytes_before, "target PE header file is unchanged on disk");
  check(file_bytes(dll_path) == dll_bytes_before, "injected DLL file is unchanged on disk");

  check(run_cli(cli_path, L"-unload " + target_args) == 0, "vein.exe -unload releases the tracked ManualMap image");
  if (first_matches && !first_matches->empty())
  {
    const auto& match = first_matches->front();
    const auto state = query_state(process.value().handle(), match.metadata_address);
    check(!state || *state == static_cast<DWORD>(MEM_FREE),
          "MetaData tail page is freed together with the image allocation");
    const auto alloc_address = static_cast<std::uintptr_t>(match.data.remote_alloc_base);
    check(query_allocation_base(process.value().handle(), alloc_address) == std::nullopt ||
              query_state(process.value().handle(), alloc_address) == static_cast<DWORD>(MEM_FREE),
          "mapped image allocation is freed after unload");
  }
  auto after_first_unload = main_base != 0 ? find_metadata(process.value(), main_base)
                                           : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
  check(after_first_unload && after_first_unload->empty(), "released ManualMap record drops out of the list");
  check(run_cli(cli_path, L"-unload " + target_args) != 0,
        "vein.exe -unload reports failure after the ManualMap image was released");

  // Multiple live ManualMap entries in one ManualMapInfo list, unloaded by -base.
  const std::wstring first_args = target_args;
  const std::wstring second_args =
      L"-pid " + std::to_wstring(target.dwProcessId) + L" -path " + quote_argument(second_dll_path.native());
  check(run_cli(cli_path, first_args + L" -method manual_map -full-memory") == 0,
        "first ManualMap image injects for the multi-entry test");
  check(run_cli(cli_path, second_args + L" -method manual_map -full-memory") == 0,
        "second distinct ManualMap image injects into the same target");
  auto multi_matches = main_base != 0 ? find_metadata(process.value(), main_base)
                                      : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
  check(multi_matches && multi_matches->size() == 2, "ManualMapInfo tracks both live images");
  if (multi_matches && multi_matches->size() == 2)
  {
    const auto& left = (*multi_matches)[0];
    const auto& right = (*multi_matches)[1];
    check(left.cave.rva == right.cave.rva && left.cave.kind == right.cave.kind,
          "both images share one linked ManualMapInfo cave");
    check(left.slot_index == 0 && right.slot_index == 1 && left.metadata_address != right.metadata_address,
          "ManualMapInfo metadata_list holds two distinct slots");
    check(left.data.image_base != right.data.image_base && left.data.remote_alloc_base != right.data.remote_alloc_base,
          "two live images have distinct bases and allocations");

    const auto unload_first_base = std::to_wstring(static_cast<unsigned long long>(left.data.image_base));
    check(run_cli(cli_path, L"-unload -pid " + std::to_wstring(target.dwProcessId) + L" -base " + unload_first_base) ==
              0,
          "-unload -base releases the image selected by mapped image base");
    auto remaining = main_base != 0 ? find_metadata(process.value(), main_base)
                                    : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
    check(remaining && remaining->size() == 1 && remaining->front().slot_index == 1 &&
              remaining->front().metadata_address == right.metadata_address,
          "only the selected linked-list entry is removed");
    const auto unload_remaining_alloc = std::to_wstring(static_cast<unsigned long long>(right.data.remote_alloc_base));
    check(run_cli(cli_path,
                  L"-unload -pid " + std::to_wstring(target.dwProcessId) + L" -base " + unload_remaining_alloc) == 0,
          "-unload -base also recognizes the allocation base");
    auto cleared = main_base != 0 ? find_metadata(process.value(), main_base)
                                  : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
    check(cleared && cleared->empty(), "all linked-list entries clear after both images unload");
    if (cleared)
    {
      vein::RemoteMemory memory(process.value());
      for (const auto slot : {left.slot_index, right.slot_index})
      {
        std::uint64_t value = 1;
        const auto address =
            main_base + left.cave.rva + vein::cli::kManualMapInfoHeaderSize + slot * sizeof(std::uint64_t);
        check(memory.read(address, &value, sizeof(value)).success() && value == 0,
              "freed ManualMapInfo slot reads back as zero");
      }
    }
  }

  // Duplicate content at different paths: exact path preference keeps unload unambiguous.
  std::error_code copy_error;
  std::filesystem::remove(copy_dll_path, copy_error);
  std::filesystem::copy_file(dll_path, copy_dll_path, std::filesystem::copy_options::overwrite_existing, copy_error);
  check(!copy_error, "duplicate-content copy of the fixture DLL is created");
  if (!copy_error)
  {
    const std::wstring copy_args =
        L"-pid " + std::to_wstring(target.dwProcessId) + L" -path " + quote_argument(copy_dll_path.native());
    check(run_cli(cli_path, first_args + L" -method manual_map -full-memory") == 0,
          "original path injects for the duplicate-content test");
    check(run_cli(cli_path, copy_args + L" -method manual_map -full-memory") == 0,
          "same-content DLL at a different path injects");
    auto duplicate_matches = main_base != 0 ? find_metadata(process.value(), main_base)
                                            : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
    check(duplicate_matches && duplicate_matches->size() == 2,
          "duplicate-content images are tracked separately by path and content");
    check(run_cli(cli_path, L"-unload -pid " + std::to_wstring(target.dwProcessId) + L" -path " +
                                quote_argument(dll_path.native())) == 0,
          "-unload -path prefers the exact recorded path over identical content at another path");
    auto after_original = main_base != 0 ? find_metadata(process.value(), main_base)
                                         : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
    check(after_original && after_original->size() == 1 &&
              equal_wstring(stored_path(after_original->front().data), copy_dll_path.native()),
          "unloading the original path leaves the same-content copy tracked");
    check(run_cli(cli_path, L"-unload -pid " + std::to_wstring(target.dwProcessId) + L" -path " +
                                quote_argument(copy_dll_path.native())) == 0,
          "unloading the copy path selects the remaining record");
    auto after_copy = main_base != 0 ? find_metadata(process.value(), main_base)
                                     : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
    check(after_copy && after_copy->empty(), "duplicate-content records clear after both unloads");
  }
  std::filesystem::remove(copy_dll_path, copy_error);

  // Same path injected twice is ambiguous for -unload -path and resolved via -base.
  check(run_cli(cli_path, second_args + L" -method manual_map -full-memory") == 0,
        "same path injects twice for the ambiguity test");
  check(run_cli(cli_path, second_args + L" -method manual_map -full-memory") == 0,
        "second injection of the same path succeeds");
  auto same_path_matches = main_base != 0 ? find_metadata(process.value(), main_base)
                                          : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
  check(same_path_matches && same_path_matches->size() == 2, "two live ManualMap entries share the same recorded path");
  check(run_cli(cli_path, L"-unload -pid " + std::to_wstring(target.dwProcessId) + L" -path " +
                              quote_argument(second_dll_path.native())) != 0,
        "-unload -path reports failure when two live images match the path");
  if (same_path_matches && same_path_matches->size() == 2)
  {
    for (const auto& match : *same_path_matches)
    {
      const auto base = std::to_wstring(static_cast<unsigned long long>(match.data.image_base));
      check(run_cli(cli_path, L"-unload -pid " + std::to_wstring(target.dwProcessId) + L" -base " + base) == 0,
            "-base disambiguates a duplicate live path");
    }
  }
  auto after_same_path = main_base != 0 ? find_metadata(process.value(), main_base)
                                        : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
  check(after_same_path && after_same_path->empty(), "duplicate-path entries clear after both -base unloads");

  // Shifted ManualMap: image base differs from the allocation base; -base must
  // still find the image by either reported address.
  check(run_cli(cli_path, first_args + L" -method manual_map -full-memory -option shift_module_base") == 0,
        "ManualMap with Vein-selected shift succeeds");
  auto shifted_matches = main_base != 0 ? find_metadata(process.value(), main_base)
                                        : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
  check(shifted_matches && shifted_matches->size() == 1, "shifted ManualMap image is tracked");
  if (shifted_matches && shifted_matches->size() == 1)
  {
    const auto& shifted = shifted_matches->front().data;
    check(shifted.image_base > shifted.remote_alloc_base && shifted.image_base - shifted.remote_alloc_base >= 0x10000 &&
              (shifted.image_base - shifted.remote_alloc_base) % 0x10000 == 0,
          "shifted image base is a 64 KiB-aligned offset above its allocation base");
    const auto alloc_base = std::to_wstring(static_cast<unsigned long long>(shifted.remote_alloc_base));
    check(run_cli(cli_path, L"-unload -pid " + std::to_wstring(target.dwProcessId) + L" -base " + alloc_base) == 0,
          "-base selects a shifted image by its allocation base");
    auto after_shifted = main_base != 0 ? find_metadata(process.value(), main_base)
                                        : std::optional<std::vector<vein::cli::MetaDataMatch>>{};
    check(after_shifted && after_shifted->empty(), "shifted ManualMap record clears after unload");
  }

  // Header fallback path (memory-only target header write, protection restored).
  test_header_fallback_metadata(process.value());

  ::TerminateProcess(target.hProcess, 0);
  ::WaitForSingleObject(target.hProcess, 5000);
  ::CloseHandle(target.hProcess);

  if (g_failures == 0)
  {
    std::println("cli_integration_test: OK");
    return 0;
  }
  std::println("cli_integration_test: FAILED ({})", g_failures);
  return 1;
}
