#pragma once

#include <cstdint>

#include "vein/core/arch.hpp"
#include "vein/core/options.hpp"
#include "vein/core/result.hpp"
#include "vein/pe/image.hpp"
#include "vein/process/process.hpp"

namespace vein
{

// dwFlags for InjectionType::LoadLibraryExW (Options::load_flags). Values
// mirror the Win32 LOAD_LIBRARY_* / DONT_RESOLVE_DLL_REFERENCES constants.
enum class LoadLibraryFlag : std::uint32_t
{
  None = 0,
  DontResolveDllReferences = 0x00000001,            // DONT_RESOLVE_DLL_REFERENCES
  AsDataFile = 0x00000002,                          // LOAD_LIBRARY_AS_DATAFILE
  AsImageResource = 0x00000020,                     // LOAD_LIBRARY_AS_IMAGE_RESOURCE
  AsDataFileExclusive = 0x00000040,                 // LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE
  RequireSignedTarget = 0x00000080,                 // LOAD_LIBRARY_REQUIRE_SIGNED_TARGET
  SearchDllLoadDir = 0x00000100,                    // LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
  SearchApplicationDir = 0x00000200,                // LOAD_LIBRARY_SEARCH_APPLICATION_DIR
  SearchUserDirs = 0x00000400,                      // LOAD_LIBRARY_SEARCH_USER_DIRS
  SearchSystem32 = 0x00000800,                      // LOAD_LIBRARY_SEARCH_SYSTEM32
  SearchDefaultDirs = 0x00001000,                   // LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
  SafeCurrentDirs = 0x00002000,                     // LOAD_LIBRARY_SAFE_CURRENT_DIRS
  SearchSystem32NoForwarder = 0x00004000,           // LOAD_LIBRARY_SEARCH_SYSTEM32_NO_FORWARDER
  OsIntegrityContinuity = 0x00008000,               // LOAD_LIBRARY_OS_INTEGRITY_CONTINUITY
};

enum class InjectionType : std::uint8_t
{
  LoadLibraryX = 0,       // kernel32 LoadLibraryW via in-target resolver (v1)
  ManualMap = 1,          // full manual mapping pipeline (v1)
  LoadLibraryExW = 2,     // kernel32 LoadLibraryExW with Options::load_flags (M7)
  LdrLoadDll = 3,         // ntdll LdrLoadDll via in-target resolver (M7)
  LdrpLoadDll = 4,        // internal ntdll loader API (M7: gated, Unsupported until resolvable)
  LdrpLoadDllInternal = 5 // innermost internal ntdll loader API (M7: gated, Unsupported until resolvable)
};

enum class ExecutionType : std::uint8_t
{
  NtCreateThreadEx = 0,
  ThreadHijack = 1,
};

// On success: union of the per-method outputs. `image_base_or_module` is
// the mapped base (ManualMap) or the HMODULE returned by LoadLibraryW
// (LoadLibraryX). `module_result` is DllMain's raw BOOL return (ManualMap)
// or, for LoadLibraryX, the same HMODULE as `image_base_or_module`.
// `stage` is the final MapStage reached (ManualMap); MapStage::None for
// LoadLibraryX. `remote_alloc_*` describes the target allocation this
// result owns: the mapped image (ManualMap, still allocated) or the
// already-freed path buffer (LoadLibraryX, reported for diagnostics only).
// On failure the caller gets Result::err(Error) instead; Error.stage carries
// the ManualMap stage (MapStage::None when not applicable), Error.nt_status
// the shellcode-written NTSTATUS, and Error.win32_error the target-side
// LastError captured by the execution stub when available.
struct InjectionResult
{
  std::uint64_t image_base_or_module{0};  // mapped base (ManualMap) / HMODULE (LoadLibraryX)
  std::int64_t module_result{0};          // DllMain BOOL raw value (ManualMap), HMODULE (LoadLibraryX)
  std::uint32_t win32_error{0};
  MapStage stage{MapStage::None};  // final MapStage reached (ManualMap)
  bool timed_out{false};
  std::uintptr_t remote_alloc_base{0};
  std::size_t remote_alloc_size{0};
};

Result<InjectionResult> inject(std::uint32_t pid,
                               const Image& image,
                               InjectionType method,
                               ExecutionType executor,
                               const Options& options = {});

Result<InjectionResult> inject(Process& process,
                               const Image& image,
                               InjectionType method,
                               ExecutionType executor,
                               const Options& options = {});

}  // namespace vein
