#include <Windows.h>
#include <TlHelp32.h>

#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>
#include <print>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arguments.hpp"
#include "meta_cave.hpp"
#include "vein/process/memory.hpp"
#include "vein/process/snapshot.hpp"

namespace
{

auto method_name(vein::InjectionType method) -> std::string_view
{
  switch (method)
  {
  case vein::InjectionType::LoadLibraryX:
    return "load_library_x";
  case vein::InjectionType::ManualMap:
    return "manual_map";
  case vein::InjectionType::LoadLibraryExW:
    return "load_library_exw";
  case vein::InjectionType::LdrLoadDll:
    return "ldr_load_dll";
  case vein::InjectionType::LdrpLoadDll:
    return "ldrp_load_dll";
  case vein::InjectionType::LdrpLoadDllInternal:
    return "ldrp_load_dll_internal";
  }
  return "unknown";
}

auto error_code_name(vein::ErrorCode code) -> std::string_view
{
  switch (code)
  {
  case vein::ErrorCode::Ok:
    return "Ok";
  case vein::ErrorCode::InvalidArgument:
    return "InvalidArgument";
  case vein::ErrorCode::FileNotFound:
    return "FileNotFound";
  case vein::ErrorCode::InvalidImage:
    return "InvalidImage";
  case vein::ErrorCode::ArchMismatch:
    return "ArchMismatch";
  case vein::ErrorCode::ProcessNotFound:
    return "ProcessNotFound";
  case vein::ErrorCode::AccessDenied:
    return "AccessDenied";
  case vein::ErrorCode::Unsupported:
    return "Unsupported";
  case vein::ErrorCode::UnsupportedCrossBitness:
    return "UnsupportedCrossBitness";
  case vein::ErrorCode::RemoteError:
    return "RemoteError";
  case vein::ErrorCode::RemoteAddressOutOfRange:
    return "RemoteAddressOutOfRange";
  case vein::ErrorCode::OutOfBounds:
    return "OutOfBounds";
  case vein::ErrorCode::Timeout:
    return "Timeout";
  case vein::ErrorCode::InternalError:
    return "InternalError";
  }
  return "Unknown";
}

auto resolve_target(const vein::cli::Arguments& args, vein::ProcessSnapshotInfo& info) -> bool
{
  if (args.target_kind == vein::cli::TargetKind::Pid)
  {
    info.pid = args.pid;
    return true;
  }

  auto snapshot = vein::ProcessesSnapshot::capture();
  if (!snapshot)
  {
    std::println(stderr, "Failed to enumerate processes: {}", snapshot.error().message);
    return false;
  }
  const std::wstring_view wanted(args.target_name);
  std::vector<std::uint32_t> matches;
  for (const auto& entry : snapshot.value().entries())
  {
    if (::CompareStringOrdinal(entry.image_name.c_str(), static_cast<int>(entry.image_name.size()), wanted.data(),
                               static_cast<int>(wanted.size()), TRUE) != CSTR_EQUAL)
      continue;
    matches.push_back(entry.pid);
  }
  if (matches.empty())
  {
    std::println(stderr, "No process with the requested image name was found");
    return false;
  }
  if (matches.size() > 1)
  {
    std::print(stderr, "Process name is ambiguous; matching PIDs:");
    for (const auto pid : matches)
      std::print(stderr, " {}", pid);
    std::println(stderr);
    return false;
  }
  info.pid = matches.front();
  return true;
}

auto equal_path(std::wstring_view left, std::wstring_view right) -> bool
{
  return left.size() <= static_cast<std::size_t>(std::numeric_limits<int>::max()) &&
         right.size() <= static_cast<std::size_t>(std::numeric_limits<int>::max()) &&
         ::CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

auto find_module_base(std::uint32_t pid, std::wstring_view full_path) -> vein::Result<std::uintptr_t>
{
  HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
  if (snapshot == INVALID_HANDLE_VALUE)
  {
    const auto error = ::GetLastError();
    return vein::Result<std::uintptr_t>::err(
        vein::Error{vein::ErrorCode::RemoteError, "Could not enumerate target modules", 0, error});
  }
  [[maybe_unused]] const auto snapshot_handle = vein::make_unique_handle(snapshot);

  MODULEENTRY32W entry{};
  entry.dwSize = sizeof(entry);
  if (!::Module32FirstW(snapshot, &entry))
  {
    const auto error = ::GetLastError();
    return vein::Result<std::uintptr_t>::err(
        vein::Error{vein::ErrorCode::RemoteError, "Could not read target module list", 0, error});
  }
  do
  {
    if (equal_path(entry.szExePath, full_path))
      return vein::Result<std::uintptr_t>::ok(reinterpret_cast<std::uintptr_t>(entry.modBaseAddr));
    entry.dwSize = sizeof(entry);
    ::SetLastError(ERROR_SUCCESS);
  } while (::Module32NextW(snapshot, &entry));

  const DWORD enumeration_error = ::GetLastError();
  if (enumeration_error != ERROR_NO_MORE_FILES && enumeration_error != ERROR_SUCCESS)
  {
    return vein::Result<std::uintptr_t>::err(
        vein::Error{vein::ErrorCode::RemoteError, "Could not finish reading target module list", 0, enumeration_error});
  }

  return vein::Result<std::uintptr_t>::err(vein::ErrorCode::FileNotFound,
                                           "No loader-managed module matches the requested full path");
}

auto remote_free_library_address(vein::Arch target_arch, std::uint32_t pid) -> vein::Result<std::uintptr_t>
{
  const auto host_arch = vein::process_arch(::GetCurrentProcess());
  if ((host_arch != vein::Arch::X86 && host_arch != vein::Arch::X64) || host_arch != target_arch)
  {
    return vein::Result<std::uintptr_t>::err(vein::ErrorCode::UnsupportedCrossBitness,
                                             "-unload requires a same-bitness host and target");
  }

  const HMODULE kernel32 = ::GetModuleHandleW(L"kernel32.dll");
  const auto free_library = kernel32 == nullptr ? nullptr : ::GetProcAddress(kernel32, "FreeLibrary");
  if (free_library == nullptr)
  {
    const auto error = ::GetLastError();
    return vein::Result<std::uintptr_t>::err(
        vein::Error{vein::ErrorCode::InternalError, "Could not resolve local FreeLibrary", 0, error});
  }

  HMODULE owner = nullptr;
  if (!::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(free_library), &owner))
  {
    const auto error = ::GetLastError();
    return vein::Result<std::uintptr_t>::err(
        vein::Error{vein::ErrorCode::InternalError, "Could not identify the module containing FreeLibrary", 0, error});
  }

  std::wstring owner_path(32768, L'\0');
  const DWORD owner_path_size = ::GetModuleFileNameW(owner, owner_path.data(), static_cast<DWORD>(owner_path.size()));
  if (owner_path_size == 0 || owner_path_size >= owner_path.size())
  {
    const auto error = ::GetLastError();
    return vein::Result<std::uintptr_t>::err(
        vein::Error{vein::ErrorCode::InternalError, "Could not read the local FreeLibrary module path", 0, error});
  }
  owner_path.resize(owner_path_size);
  const auto owner_base = reinterpret_cast<std::uintptr_t>(owner);
  const auto local_function = reinterpret_cast<std::uintptr_t>(free_library);
  if (local_function < owner_base)
  {
    return vein::Result<std::uintptr_t>::err(vein::ErrorCode::InternalError,
                                             "Resolved FreeLibrary address is outside its owning module");
  }
  const auto rva = local_function - owner_base;
  const auto remote_owner = find_module_base(pid, owner_path);
  if (!remote_owner)
  {
    return vein::Result<std::uintptr_t>::err(
        vein::Error{vein::ErrorCode::RemoteError, "Could not locate the target module containing FreeLibrary",
                    remote_owner.error().nt_status, remote_owner.error().win32_error});
  }
  if (remote_owner.value() > std::numeric_limits<std::uintptr_t>::max() - rva)
  {
    return vein::Result<std::uintptr_t>::err(vein::ErrorCode::RemoteAddressOutOfRange,
                                             "Remote FreeLibrary address overflows the host pointer width");
  }
  return vein::Result<std::uintptr_t>::ok(remote_owner.value() + rva);
}

auto load_image_for_injection(const std::filesystem::path& path, bool full_memory) -> vein::Result<vein::Image>
{
  if (!full_memory)
    return vein::Image::load_file(path);

  std::error_code ec;
  if (!std::filesystem::exists(path, ec))
    return vein::Result<vein::Image>::err(vein::ErrorCode::FileNotFound, "file not found: " + path.string());
  std::ifstream file(path, std::ios::binary | std::ios::ate);
  if (!file)
    return vein::Result<vein::Image>::err(vein::ErrorCode::InvalidArgument, "cannot open file: " + path.string());
  const auto size = file.tellg();
  if (size < 0)
    return vein::Result<vein::Image>::err(vein::ErrorCode::InvalidImage, "cannot stat file size");
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
  file.seekg(0, std::ios::beg);
  if (size > 0 && !file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size)))
    return vein::Result<vein::Image>::err(vein::ErrorCode::InvalidImage, "short read on file");
  return vein::Image::from_memory(bytes);
}

auto unload_manual_map(vein::Process& process, std::uintptr_t main_base, std::wstring_view absolute_path,
                       bool have_path, const std::optional<std::uintptr_t>& base_selector,
                       const std::vector<vein::cli::MetaDataMatch>& matches) -> std::optional<int>
{
  auto file_content = std::optional<vein::cli::ContentHash>{};
  if (have_path)
  {
    if (auto hashed = vein::cli::content_hash_file(std::filesystem::path(std::wstring(absolute_path))); hashed)
      file_content = hashed.value();
  }

  std::vector<vein::cli::MetaDataMatch> live;
  std::vector<vein::cli::MetaDataMatch> content_matches;
  for (const auto& match : matches)
  {
    if ((match.data.flags & vein::cli::kMetaDataFlagReleased) != 0)
      continue;
    if (base_selector.has_value())
    {
      if (match.data.image_base == static_cast<std::uint64_t>(*base_selector) ||
          match.data.remote_alloc_base == static_cast<std::uint64_t>(*base_selector))
        live.push_back(match);
      continue;
    }
    if (!have_path)
      continue;
    // Prefer an exact recorded path over a content-only match so a copy with
    // identical bytes cannot make unloading the original path ambiguous.
    if (vein::cli::meta_data_matches_path(match.data, absolute_path, std::nullopt))
      live.push_back(match);
    else if (file_content.has_value() && vein::cli::meta_data_matches_path(match.data, absolute_path, file_content))
      content_matches.push_back(match);
  }
  if (live.empty() && !base_selector.has_value())
    live = std::move(content_matches);
  if (live.empty())
    return std::nullopt;
  if (live.size() > 1)
  {
    std::println(stderr, "More than one live ManualMap image matches the unload selector in PID {}:", process.pid());
    for (const auto& match : live)
      std::println(stderr, "  module=0x{:X} allocation=0x{:X}", match.data.image_base, match.data.remote_alloc_base);
    return 1;
  }

  const auto& match = live.front();
  const auto host_arch = vein::process_arch(::GetCurrentProcess());
  if ((host_arch != vein::Arch::X86 && host_arch != vein::Arch::X64) || host_arch != process.arch())
  {
    std::println(stderr, "ManualMap unload requires a same-bitness x86/x64 host and target");
    return 1;
  }
  auto restored = vein::cli::injection_result_from_meta_data(match.data);
  if (!restored)
  {
    const auto& error = restored.error();
    std::println(stderr, "ManualMap metadata is invalid: {}", error.message);
    return 1;
  }
  auto released = vein::release_image(process, restored.value());
  if (!released)
  {
    // Persist progress flags that release_image completed: a retry must skip
    // steps whose remote allocations may already have been freed.
    auto updated = match.data;
    updated.flags = vein::cli::meta_data_flags_from_result(restored.value());
    if (auto persisted = vein::cli::write_meta_data(process, match.metadata_address, updated); !persisted)
      std::println(stderr, "Warning: could not persist ManualMap release progress: {}", persisted.error().message);
    const auto& error = released.error();
    std::println(stderr, "ManualMap unload failed: {} ({}) NTSTATUS=0x{:08X}", error.message,
                 error_code_name(error.code), static_cast<std::uint32_t>(error.nt_status));
    return 1;
  }
  // The MetaData page was part of the image allocation and is freed with it,
  // so only the ManualMapInfo slot has to be cleared here.
  if (auto cleared = vein::cli::clear_meta_data_slot(process, main_base, match.cave, match.slot_index); !cleared)
    std::println(stderr, "Warning: could not clear ManualMapInfo slot: {}", cleared.error().message);
  std::println("Unloaded ManualMap image: PID={} module=0x{:X} allocation=0x{:X} path='{}'", process.pid(),
               match.data.image_base, match.data.remote_alloc_base,
               have_path ? std::filesystem::path(std::wstring(absolute_path)).string() : std::string("<base>"));
  return 0;
}

auto target_main_module_base(vein::Process& process) -> vein::Result<std::uintptr_t>
{
  std::wstring image_path(32768, L'\0');
  DWORD length = static_cast<DWORD>(image_path.size());
  if (!::QueryFullProcessImageNameW(process.handle(), 0, image_path.data(), &length))
  {
    const auto error = ::GetLastError();
    return vein::Result<std::uintptr_t>::err(
        vein::Error{vein::ErrorCode::RemoteError, "Could not resolve target main module path", 0, error});
  }
  image_path.resize(length);
  return find_module_base(process.pid(), image_path);
}

auto unload_module(vein::Process& process, const std::optional<std::filesystem::path>& module_path,
                   std::optional<std::uintptr_t> base_selector, std::uint32_t timeout_ms) -> int
{
  vein::Result<std::filesystem::path> absolute_path_result =
      vein::Result<std::filesystem::path>::err(vein::ErrorCode::InvalidArgument, "no path provided");
  if (module_path.has_value())
  {
    std::error_code path_error;
    const auto absolute_path = std::filesystem::absolute(*module_path, path_error).lexically_normal();
    if (path_error)
    {
      std::println(stderr, "Failed to resolve DLL path: {}", path_error.message());
      return 1;
    }
    absolute_path_result = vein::Result<std::filesystem::path>::ok(absolute_path);
  }
  const bool have_path = module_path.has_value();
  std::filesystem::path absolute_path;
  if (have_path)
    absolute_path = absolute_path_result.value();

  const auto main_base = target_main_module_base(process);
  if (!main_base)
  {
    const auto& error = main_base.error();
    std::println(stderr, "Could not locate target main module: {} (Win32={})", error.message, error.win32_error);
    return 1;
  }
  const auto metadata_matches = vein::cli::find_all_meta_data(process, main_base.value());
  if (!metadata_matches)
  {
    const auto& error = metadata_matches.error();
    std::println(stderr, "Could not read target ManualMap metadata: {} (Win32={})", error.message, error.win32_error);
    return 1;
  }
  if (const auto manual_result = unload_manual_map(process, main_base.value(), absolute_path.native(), have_path,
                                                   base_selector, metadata_matches.value()))
    return *manual_result;

  if (!have_path)
  {
    std::println(stderr, "No live ManualMap image matches image base 0x{:X}",
                 static_cast<std::uint64_t>(*base_selector));
    return 1;
  }

  const auto module_base = find_module_base(process.pid(), absolute_path.native());
  if (!module_base)
  {
    const auto& error = module_base.error();
    if (error.code == vein::ErrorCode::FileNotFound)
      std::println(stderr, "{}; no tracked ManualMap image is live for this path", error.message);
    else
      std::println(stderr, "{} (Win32={})", error.message, error.win32_error);
    return 1;
  }

  const auto routine = remote_free_library_address(process.arch(), process.pid());
  if (!routine)
  {
    const auto& error = routine.error();
    std::println(stderr, "{} (Win32={})", error.message, error.win32_error);
    return 1;
  }

  HANDLE thread =
      ::CreateRemoteThread(process.handle(), nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(routine.value()),
                           reinterpret_cast<void*>(module_base.value()), 0, nullptr);
  if (thread == nullptr)
  {
    std::println(stderr, "Could not start remote FreeLibrary (Win32={})", ::GetLastError());
    return 1;
  }
  [[maybe_unused]] const auto thread_handle = vein::make_unique_handle(thread);
  const DWORD wait = ::WaitForSingleObject(thread, timeout_ms);
  if (wait == WAIT_TIMEOUT)
  {
    std::println(stderr, "Timed out waiting for FreeLibrary in PID {}; it may still complete, do not retry blindly",
                 process.pid());
    return 1;
  }
  if (wait != WAIT_OBJECT_0)
  {
    std::println(stderr, "Wait for FreeLibrary thread failed (Win32={})", ::GetLastError());
    return 1;
  }

  DWORD freed = 0;
  if (!::GetExitCodeThread(thread, &freed))
  {
    std::println(stderr, "Could not read FreeLibrary result (Win32={})", ::GetLastError());
    return 1;
  }
  if (freed == 0)
  {
    std::println(stderr, "FreeLibrary returned FALSE for module 0x{:X}",
                 static_cast<std::uint64_t>(module_base.value()));
    return 1;
  }
  std::println("Unloaded one loader reference: PID={} module=0x{:X} path='{}'", process.pid(),
               static_cast<std::uint64_t>(module_base.value()), absolute_path.string());
  return 0;
}

auto run(std::span<const std::wstring_view> raw_args) -> int
{
  auto parsed = vein::cli::parse_arguments(raw_args);
  if (!parsed.success())
  {
    std::println(stderr, "{}\n\n{}", parsed.error, vein::cli::usage());
    return 2;
  }
  const auto& args = parsed.arguments;
  if (args.help)
  {
    std::println("{}", vein::cli::usage());
    return 0;
  }

  vein::ProcessSnapshotInfo target_info{};
  if (!resolve_target(args, target_info))
    return 2;

  auto process = vein::Process::open(target_info.pid);
  if (!process)
  {
    const auto& error = process.error();
    std::println(stderr, "Failed to open PID {}: {} ({}, Win32={})", target_info.pid, error.message,
                 error_code_name(error.code), error.win32_error);
    return error.code == vein::ErrorCode::ProcessNotFound ? 2 : 1;
  }

  std::optional<std::filesystem::path> absolute_path;
  if (!args.path.empty())
  {
    std::error_code path_error;
    const auto resolved = std::filesystem::absolute(std::filesystem::path(args.path), path_error).lexically_normal();
    if (path_error)
    {
      std::println(stderr, "Failed to resolve DLL path: {}", path_error.message());
      return 1;
    }
    absolute_path = resolved;
  }

  if (args.unload)
    return unload_module(process.value(), absolute_path,
                         args.base_explicit ? std::optional<std::uintptr_t>(args.base) : std::nullopt, args.timeout_ms);

  auto image = load_image_for_injection(*absolute_path, args.full_memory);
  if (!image)
  {
    const auto& error = image.error();
    std::println(stderr, "Failed to load '{}': {} ({})", absolute_path->string(), error.message,
                 error_code_name(error.code));
    return 1;
  }
  const auto content = vein::cli::content_hash_bytes(image.value().bytes());
  if (!content)
  {
    std::println(stderr, "Failed to hash '{}': {}", absolute_path->string(), content.error().message);
    return 1;
  }

  const bool manual_map = args.method == vein::InjectionType::ManualMap;
  vein::InjectionParam param{
      .process = &process.value(),
      .image = std::move(image.value()),
      .method = args.method,
      .execution_type = args.execution_type,
      .timeout = std::chrono::milliseconds{args.timeout_ms},
      .user_data = args.user_data,
      .options = args.options_explicit ? args.options : 0,
      .load_flags = args.load_flags,
      .manual_map_metadata_bytes = manual_map ? vein::cli::kMetaDataPageSize : 0,
  };
  if (args.verbose)
  {
    param.log = [](vein::LogLevel level, std::string_view text, void*) {
      std::println(stderr, "[vein:{}] {}", static_cast<unsigned>(level), text);
    };
  }

  auto result = vein::inject(param);
  if (!result)
  {
    const auto& error = result.error();
    std::println(stderr, "Injection failed: {} ({}) stage={} NTSTATUS=0x{:08X} Win32={} method={} PID={}",
                 error.message, error_code_name(error.code), static_cast<std::uint32_t>(error.stage),
                 static_cast<std::uint32_t>(error.nt_status), error.win32_error, method_name(args.method),
                 target_info.pid);
    return 1;
  }

  auto& injected = result.value();
  if (manual_map && injected.remote_alloc_base != 0 && !injected.released)
  {
    if (injected.metadata_base == 0 || injected.metadata_size < vein::cli::kMetaDataPageSize)
    {
      std::println(stderr, "ManualMap injection did not reserve metadata storage");
      auto rollback = vein::release_image(process.value(), injected);
      if (!rollback)
        std::println(stderr, "Rollback after metadata failure was incomplete: {}", rollback.error().message);
      return 1;
    }
    const auto record = vein::cli::make_meta_data(injected, injected.metadata_base, absolute_path->native(),
                                                  vein::cli::MetaIdentityKind::PathAndContent, content.value(),
                                                  process.value().pid(), process.value().arch());
    auto written = vein::cli::write_meta_data(process.value(), injected.metadata_base, record);
    if (!written)
    {
      const auto& error = written.error();
      std::println(stderr, "Failed to write target ManualMap metadata: {} (NTSTATUS=0x{:08X})", error.message,
                   static_cast<std::uint32_t>(error.nt_status));
      auto rollback = vein::release_image(process.value(), injected);
      if (!rollback)
        std::println(stderr, "Rollback after metadata failure was incomplete: {}", rollback.error().message);
      return 1;
    }
    const auto main_base = target_main_module_base(process.value());
    if (!main_base)
    {
      const auto& error = main_base.error();
      std::println(stderr, "Failed to locate target main module for ManualMapInfo: {} (Win32={})", error.message,
                   error.win32_error);
      auto rollback = vein::release_image(process.value(), injected);
      if (!rollback)
        std::println(stderr, "Rollback after metadata failure was incomplete: {}", rollback.error().message);
      return 1;
    }
    auto registered =
        vein::cli::register_manual_map_metadata(process.value(), main_base.value(), injected.metadata_base);
    if (!registered)
    {
      const auto& error = registered.error();
      std::println(stderr, "Failed to register target ManualMapInfo: {} (NTSTATUS=0x{:08X})", error.message,
                   static_cast<std::uint32_t>(error.nt_status));
      auto rollback = vein::release_image(process.value(), injected);
      if (!rollback)
        std::println(stderr, "Rollback after metadata failure was incomplete: {}", rollback.error().message);
      return 1;
    }
  }
  std::println(
      "Injection succeeded: method={} PID={} image=0x{:X} module=0x{:X} stage={} allocation_kind={} size=0x{:X}",
      method_name(args.method), target_info.pid, injected.image_base_or_module,
      static_cast<std::uint64_t>(injected.module_result), static_cast<std::uint32_t>(injected.stage),
      static_cast<std::uint32_t>(injected.remote_alloc_kind), injected.remote_alloc_size);
  return 0;
}

}  // namespace

auto wmain(int argc, wchar_t* argv[]) -> int
{
  std::vector<std::wstring_view> args;
  args.reserve(argc > 1 ? static_cast<std::size_t>(argc - 1) : 0);
  for (int i = 1; i < argc; ++i)
    args.emplace_back(argv[i]);
  return run(args);
}
