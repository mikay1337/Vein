# Vein

A standalone Windows DLL-injection library for x86/x64: `LoadLibraryX` and
full `ManualMap` (relocations, security cookie, imports/delay-imports,
exception table, TLS, per-section protection, `DllMain`), executed via
`NtCreateThreadEx` or `ThreadHijack`, including cross-bitness host→target
combinations. No dependency on `InsomniaCore`; it uses the Windows SDK/ntdll,
`asmjit`, and `pepdb` (`peview` plus optional `pdbview`), linked statically.

- Windows 10/11, MSVC, C++23
- Build targets: Win32 (x86) and x64 hosts
- Single public include: `<vein/vein.hpp>`
- Library targets: `vein::static` and `vein::shared` (`vein::vein` remains a
  compatibility alias for the static library)
- CLI executable target: `vein_cli`, output as `vein.exe`, linked statically

## Building

```powershell
# Presets (CMakePresets.json):
cmake --preset x64
cmake --build --preset x64-release
ctest --preset x64-release              # 11/11

cmake --preset x86
cmake --build --preset x86-release
ctest --preset x86-release              # 11/11

# Install libraries, CLI, public headers and CMake package files:
cmake --install out/x64 --config Release --prefix C:\\deps\\vein-x64

# Or configure + build + test in one go:
cmake --workflow --preset x64-release
cmake --workflow --preset x86-release

# Equivalent manual commands:
cmake -S . -B out/x64 -A x64
cmake --build out/x64 --config Release
ctest --test-dir out/x64 -C Release
```

Configure presets: `x64`, `x86`, `clangd` (Ninja + clang-cl, writes
`out/clangd/compile_commands.json`), `clangd-x86`. Build presets:
`x64-release`, `x64-debug`, `x86-release`, `x86-debug`, `clangd`,
`clangd-x86`. Test presets mirror the build presets; workflows
`x64-release` / `x86-release` run configure+build+test.

### Tooling (clang-format / clang-tidy / clangd)

The written conventions live in [`docs/coding-standard.md`](docs/coding-standard.md);
the config files below enforce them.

- `.clang-format` — repo style (2 spaces, Allman, 120 cols, trailing return
  types, left-bound pointers). `clang-format -i <files>` or
  `git clang-format`.
- `.clang-tidy` — correctness/lifetime focused check set (bugprone,
  clang-analyzer, cert, concurrency, performance, portability) with the noisy
  style/format checks disabled. Run with a compile database:
  `clang-tidy -p out/clangd <files>`.
- `.clangd` — language server config. The Visual Studio generator does not
  emit a compilation database, so configure the Ninja preset first:
  `cmake --preset clangd` (clang-cl and the Windows SDK headers must be
  discoverable; a Visual Studio Developer Prompt works), then `clangd` uses
  `out/clangd` automatically. Switch
  `CompileFlags.CompilationDatabase` to `out/clangd-x86` to analyse the
  32-bit build.

### Dependencies

`asmjit` (https://github.com/mikay1337/asmjit) and `pepdb`
(https://github.com/mikay1337/pepdb) are reused when the parent project already
defines `asmjit::asmjit` / `peview::peview`, and otherwise fetched with
`FetchContent` at the latest commit of the fork's default branch (`master` /
`main`). `peview` (PE parsing) is always linked; `pdbview` (PDB symbol
resolution) follows `VEIN_ENABLE_PEPDB`. See
[`thirdparty/README.md`](thirdparty/README.md) for pinning
(`VEIN_ASMJIT_GIT_TAG` / `VEIN_PEPDB_GIT_TAG`).

Options: `-DVEIN_BUILD_TESTS=ON` (default), `-DVEIN_FETCH_DEPENDENCIES=OFF` to
forbid fetching (a missing target becomes an error), `-DVEIN_ENABLE_LOG=ON`
(default) to compile in the `VEIN_LOG*` macros (`-DVEIN_ENABLE_LOG=OFF`
compiles them out as no-ops), and `-DVEIN_ENABLE_PEPDB=ON` (default) to link
`pdbview` for PDB-based resolution of internal ntdll symbols.

Build switches: `VEIN_BUILD_STATIC`, `VEIN_BUILD_SHARED`, and `VEIN_BUILD_CLI`
are ON by default. The CLI requires the static library. Disable both library
types only by disabling the CLI and tests as well (at least one library type
must remain enabled). `VEIN_BUILD_TESTS` adds parser and shared-library API
tests in addition to the existing suite.

### PDB-based ntdll symbol resolution

The loader-owned TLS path needs `LdrpHandleTlsData` and `LdrpTlsList`, which
ntdll never exports. Vein resolves them from the *target's* PDB instead of a
hard-coded RVA table:

1. read the CodeView `RSDS` record (GUID + age + PDB name) from the target
   ntdll headers,
2. look the PDB up in the local cache, else download it from the Microsoft
   symbol server,
3. parse it with `pdbview` (pepdb) and read both RVAs.

The in-target stub still re-validates the handler's prologue bytes before
calling it, so a bad resolution can never be executed - it falls back to the
manual TLS path. The exact-build table in `src/injection_host.cpp` is the
fallback for hosts with no symbol access.

Cache/search path come from `VEIN_NT_SYMBOL_PATH`, else `_NT_SYMBOL_PATH`,
else `srv*%LOCALAPPDATA%\Vein\symbols*https://msdl.microsoft.com/download/symbols`.
Once a PDB is cached, resolution is offline and takes no network round trip.

Linking from CMake:

```cmake
target_link_libraries(my_tool PRIVATE vein::vein)
```

New consumers can select an explicit library type with `vein::static` or
`vein::shared`; the `vein::vein` alias continues to refer to `vein::static`.
On Windows, shared-library consumers must use a compatible MSVC toolset and
runtime because public result and image types contain standard-library-owned
data (including `std::string`, `std::vector`, and `std::function`). Vein
statically links its asmjit, peview, and optional pdbview dependencies, so the
installed Vein DLL does not require those DLLs at runtime.

## Command-line injector

`vein.exe` is built from the static Vein library. Choose exactly one target
selector (`-pid` or `-name`), provide the DLL path, and select a method:

```powershell
vein.exe -pid 1234 -method manual_map -path .\inject.dll
vein.exe -name notepad.exe -method manual_map -path .\inject.dll -verbose
```

`-pid` accepts decimal or `0x`-prefixed hexadecimal values. `-name` matches
the process image name case-insensitively and exactly; if more than one process
has that name, the command fails and prints the matching PIDs rather than
choosing one arbitrarily. The target is opened with Vein's standard process
access rights.

Supported methods are `load_library_x` (default), `manual_map`, `ldr_load_dll`,
`ldrp_load_dll`, and `ldrp_load_dll_internal`. `load_library_x` calls
`kernel32!LoadLibraryExW(path, NULL, load_flags)`. The last two currently
return `Unsupported` as documented above. `-execution` accepts
`nt_create_thread_ex` (default) or `thread_hijack`. Optional flags include
`-timeout <ms>`, `-user-data <value>`, `-load-flags <value>`,
`-option <manual-map-option>`, `-no-option <manual-map-option>`,
`-full-memory`, `-unload`, `-verbose`, and `-help`. Numeric option values
accept decimal or `0x` hexadecimal notation. Shift has no numeric CLI
argument: `-option shift_module_base` only enables shifting, and Vein chooses
the internal image shift value.

`-full-memory` is a ManualMap-only input mode: the CLI reads the DLL bytes
into a local buffer and builds the image with `Image::from_memory` instead of
`Image::load_file`, which forces ManualMap's private allocate+copy path (no
`SEC_IMAGE` section view). It requires `-method manual_map`; loader-based
methods still need a file-backed image because the target loads by path.
Example: `vein.exe -pid 1234 -method manual_map -path .\inject.dll
-full-memory`.

`-unload` is a separate mode: provide `-pid` or `-name`, plus exactly one of
`-path <dll>` or `-base <image_base>`; `-method` is not used in this mode.
For a ManualMap image, `vein.exe` requests one extra page in the image's private
allocation and writes a self-identifying, checksummed `MetaData` record there
after a successful map. `MetaData` lives in the allocation tail, so it is freed
automatically with the image and does not require a separate remote allocation.
Tracked ManualMap always uses a private allocation rather than a `SEC_IMAGE`
section view.

The target keeps one checksummed `ManualMapInfo` header in a PE cave selected
once per target with fallback order: writable non-discardable section tail,
other non-discardable section tail, then PE header slack after the section
table. It contains `metadata_list[]` slots; each non-zero slot points to one
live image's `MetaData`, and zero marks a free slot, so multiple ManualMap
images can be tracked at once. Only section-tail padding after section content
is used, never internal zero runs inside section data. Every cave write
validates that the region is zero or already a valid record, temporarily
changes only the needed page protection, and restores the original protection.
When the PE header fallback is used, the write is memory-only in the target
process and never modifies the `.exe` on disk.

A later `-unload -path <dll>` or `-unload -base <image_base>` looks up the
tracked `MetaData`, calls Vein's `release_image` (imports/exception rollback,
loader-owned TLS rollback, then unmap/free), and clears the list slot. `-base`
selects an image by mapped image base (it also recognizes the allocation base)
and is intended for memory-only or duplicate-content cases. Identity is
recorded as path plus raw-byte content hash; an exact recorded path match is
preferred over a content-only match, and an ambiguous selector fails and lists
the candidate bases rather than choosing arbitrarily. Release progress flags
are persisted in `MetaData` before the allocation is freed: a partially failed
unload keeps the record so it can be retried safely, while a completed unload
frees the tail page and clears the slot, so a second unload reports failure.
If no live ManualMap metadata matches the path, `-unload -path` falls back to
loader-managed mode and calls the target's `FreeLibrary` once, releasing one
loader reference; other references may keep the DLL loaded. The target and CLI
must have matching x86/x64 architecture. Metadata is per-process and dies with
the target process; no host-side state file is written, so PID reuse cannot
apply a stale record.

Exit codes: `0` means injection/unload succeeded or help was shown; `1` means
image, process-open, injection, or unload failure; `2` means invalid arguments
or an unresolvable target. On successful injection, ManualMap allocations
remain resident in the target until a matching `-unload` releases them.

After installation, a consumer can use the exported CMake package:

```cmake
find_package(vein CONFIG REQUIRED)
target_link_libraries(my_tool PRIVATE vein::static) # or vein::shared
```

## Quick start

```cpp
#include <charconv>
#include <print>
#include <string_view>

#include "vein/vein.hpp"

int main(int argc, char** argv)
{
  if (argc < 3)
  {
    std::println("usage: {} <pid> <dll>", argv[0]);
    return 1;
  }
  std::uint32_t pid = 0;
  const std::string_view pid_arg = argv[1];
  if (const auto [ptr, ec] = std::from_chars(pid_arg.data(), pid_arg.data() + pid_arg.size(), pid);
      ec != std::errc{} || ptr != pid_arg.data() + pid_arg.size())
  {
    std::println(stderr, "invalid pid: {}", pid_arg);
    return 1;
  }

  auto image = vein::Image::load_file(argv[2]);
  if (!image)
  {
    std::println(stderr, "load failed: {}", image.error().message);
    return 1;
  }

  vein::InjectionParam param{
      .pid = pid,
      .image = image.value(),
      .method = vein::InjectionType::ManualMap,
      .execution_type = vein::ExecutionType::NtCreateThreadEx,
      .timeout = std::chrono::milliseconds{5000},
      .user_data = reinterpret_cast<std::uintptr_t>(&some_caller_state),  // DllMain lpReserved
      .log = [](vein::LogLevel level, std::string_view msg, void* ctx) {
        (void)ctx;
        std::println("[vein {}] {}", static_cast<unsigned>(level), msg);
      },
  };

  auto result = vein::inject(param);
  if (!result)
  {
    const auto& e = result.error();
    std::println(stderr, "inject failed: {} (code {} stage {} nt 0x{:08X})", e.message,
                 static_cast<unsigned>(e.code), static_cast<unsigned>(e.stage),
                 static_cast<unsigned>(e.nt_status));
    return 1;
  }

  std::println("mapped base = 0x{:X}, DllMain BOOL = {}",
               static_cast<unsigned long long>(result.value().image_base_or_module),
               static_cast<long long>(result.value().module_result));
  return 0;
}
```

## Public API

All types live in namespace `vein` and are reachable from `<vein/vein.hpp>`
(+ `<vein/process/memory.hpp>` / `<vein/process/snapshot.hpp>` for the
helpers below). No exceptions are thrown for runtime errors; every fallible
operation returns `Result<T>` with an `Error` on failure.

### `vein::inject`

Primary (single-call, aggregate parameter):

```cpp
Result<InjectionResult> inject(const InjectionParam& param);
```

```cpp
vein::InjectionParam param{
    .pid = pid,                                     // or .process = &process
    .image = image,
    .method = vein::InjectionType::ManualMap,       // alias: .injection_type
    .execution_type = vein::ExecutionType::NtCreateThreadEx,
    .timeout = std::chrono::milliseconds{5000},
    .user_data = reinterpret_cast<std::uintptr_t>(&state),
    .options = vein::kDefaultManualMapOptions,
    .load_flags = 0,
    .log = my_log_fn,
    .log_context = my_ctx,
};
auto result = vein::inject(param);
```

`InjectionParam` fields:

| Field | Meaning |
|---|---|
| `pid` | Target process id. Used when `process == nullptr`; `0` + no process is rejected with `InvalidArgument` |
| `process` | Optional open `Process*` (reuses the handle); wins over `pid` |
| `image` | `Image` by value (copied; may outlive the `Result<Image>` it came from) |
| `method` / `injection_type` | `InjectionType` (alias; `method` wins if both set; default `LoadLibraryX`) |
| `execution_type` | `ExecutionType` (default `NtCreateThreadEx`) |
| `timeout`, `user_data`, `options`, `load_flags`, `manual_map_metadata_bytes`, `log`, `log_context` | Same meaning as in `InjectionOptions` above |
| `dllmain_reserved`, `flags` | Legacy aliases (`dllmain_reserved` wins when non-zero; `flags` used when `options == 0`) |

Fluent builder API:

```cpp
auto result = vein::InjectionBuilder{}
    .pid(pid) // or .process(process)
    .image(image)
    .method(vein::InjectionType::ManualMap)
    .execution_type(vein::ExecutionType::NtCreateThreadEx)
    .timeout(std::chrono::milliseconds{5000})
    .user_data(reinterpret_cast<std::uintptr_t>(&state))
    .options(vein::kDefaultManualMapOptions)
    .manual_map_metadata_bytes(0x1000)  // optional ManualMap tail reservation
    .inject();
```

Validates image/target architecture match, the DLL is a DLL, and options
(see `InjectionOptions`); then dispatches by `InjectionType`. Both APIs use
the same validation and execution path. `inject(param)` opens `param.pid`
when `param.process == nullptr`; the builder's `.pid(...)` behaves likewise.
`.process(process)` reuses an open handle and is non-owning for the duration of
the synchronous injection call. The old positional overloads were removed;
migrate them to `InjectionParam` or `InjectionBuilder`.

### Enums

```cpp
enum class InjectionType : std::uint8_t
{
  LoadLibraryX = 0,        // kernel32 LoadLibraryExW(path, NULL, load_flags) (v1)
  ManualMap = 1,           // full manual mapping pipeline (v1)
  // Value 2 was the removed LoadLibraryExW type; LoadLibraryX performs that call.
  LdrLoadDll = 3,          // ntdll LdrLoadDll (M7)
  LdrpLoadDll = 4,         // internal ntdll API: Unsupported until resolvable (M7)
  LdrpLoadDllInternal = 5  // internal ntdll API: Unsupported until resolvable (M7)
};
enum class ExecutionType : std::uint8_t { NtCreateThreadEx = 0, ThreadHijack = 1 };
enum class Arch : std::uint8_t { Unknown = 0, X86 = 1, X64 = 2 };
```

`LoadLibraryFlag` mirrors the Win32 `LOAD_LIBRARY_*` /
`DONT_RESOLVE_DLL_REFERENCES` constants for `Options::load_flags`
(`None`, `DontResolveDllReferences`, `AsDataFile`, `AsImageResource`,
`AsDataFileExclusive`, `RequireSignedTarget`, `SearchDllLoadDir`,
`SearchApplicationDir`, `SearchUserDirs`, `SearchSystem32`,
`SearchDefaultDirs`, `SafeCurrentDirs`, `SearchSystem32NoForwarder`,
`OsIntegrityContinuity`).

Loader-based methods (`LoadLibraryX`, `LdrLoadDll`) require a file-backed image
(`Image::load_file`) — the target loads by path.
`LdrpLoadDll`/`LdrpLoadDllInternal` currently fail with
`ErrorCode::Unsupported`: the internal entry points are not exported and a
per-build scan gated on the target ntdll TimeDateStamp is not implemented;
no address is ever guessed.

### `InjectionOptions` (`using Options = InjectionOptions`)

`include/vein/core/options.hpp`. The legacy `Injector` options model
(bitmask enums + `make_options`/`set_option`/`unset_option`/`has_option`)
is reused for option bits; `Options` remains an alias for
`InjectionOptions` (the positional injection overloads themselves have been
removed).

```cpp
using OptionsType = std::uint32_t;

enum class CloakOptions : std::uint8_t {
  EraseHeader = 0, FakeHeader, UnlinkFromPeb, ThreadCreatedCloaked,
  ScrambleDllName, LoadDllCopy, HijackHandle,
};
enum class ThreadCreationOptions : std::uint8_t {
  FakeStartAddress = 8, HideFromDebugger, SkipThreadAttach, FakeTebClientId,
};
enum class ManualMapOptions : std::uint8_t {
  MapFromMemory = 12, ShiftModuleBase, NoResolveImport, NoResolveDelayImport,
  NoExcuteTls, NoEnableExceptions, NoSetPageProtections, NoRunDllMain,
  RunUnderLdrLock, CleanDataDir, LinkModule,
};

template <class... Args> constexpr OptionsType set_option(OptionsType, Args&&...);
template <class... Args> constexpr OptionsType unset_option(OptionsType, Args&&...);
template <class... Args> constexpr OptionsType make_options(Args&&...);
constexpr bool has_option(OptionsType, auto option);

enum class LogLevel : std::uint8_t { Trace = 0, Debug, Info, Warn, Error };
using LogFn = std::function<void(LogLevel, std::string_view, void*)>;

struct InjectionOptions {
  std::chrono::milliseconds timeout{5000};
  std::uintptr_t user_data{0};   // lpReserved for DllMain(DLL_PROCESS_ATTACH)
  OptionsType options{0};        // 0 == kDefaultManualMapOptions
  std::uint32_t load_flags{0};   // LoadLibraryX kernel32!LoadLibraryExW dwFlags
  std::size_t manual_map_metadata_bytes{0};  // ManualMap private tail reservation
  LogFn log{};                   // user-defined host log callback
  void* log_context{nullptr};    // opaque pointer passed as 3rd callback arg

  // legacy compatibility fields (pre-InjectionOptions):
  std::uintptr_t dllmain_reserved{0};  // old name of user_data
  std::uint32_t flags{0};              // old name of options
};
using Options = InjectionOptions;  // option payload type
```

- `timeout` — how long `inject` waits for the in-target stub to finish.
  Negative values are rejected with `ErrorCode::InvalidArgument`. On
  timeout the error code is `ErrorCode::Timeout` and the deployed stub
  region is intentionally left allocated (the executing thread may still
  reference it); `InjectionResult::timed_out` is set when a result is
  returned despite the timeout.
- `user_data` — user-defined value passed as `lpReserved` to
  `DllMain(HINSTANCE, DLL_PROCESS_ATTACH, reserved)` during ManualMap
  (x64 and x86). TLS callbacks keep `Reserved == nullptr` (loader
  behaviour). `dllmain_reserved` is the old field name; if non-zero it
  wins, so legacy code keeps working.
- `options` — bitmask composed with `make_options(...)`. `0` means
  `kDefaultManualMapOptions` (`RunUnderLdrLock | CleanDataDir`). Base shifting
  is opt-in. Setting any bit replaces the
  defaults, so start from `kDefaultManualMapOptions` and
  `set_option`/`unset_option` to change one bit. Wired ManualMap bits:

  | Bit | Effect |
  |---|---|
  | `MapFromMemory` | Skip the `SEC_IMAGE` section view; always use private allocate+copy |
  | `ShiftModuleBase` | Vein chooses a random 64 KiB-aligned shift from 64 KiB to 16 MiB and uses private allocate+copy (default off) |
  | `NoResolveImport` | Skip the normal import directory (request `import_rva = 0`) |
  | `NoResolveDelayImport` | Skip the delay-import directory |
  | `NoExcuteTls` | Skip TLS stage (manual and loader-owned) |
  | `NoEnableExceptions` | x64: skip `RtlAddFunctionTable` |
  | `NoSetPageProtections` | Skip the final per-section protection pass (staging stays RWX) |
  | `NoRunDllMain` | Skip `DllMain(DLL_PROCESS_ATTACH)` |
  | `RunUnderLdrLock` | Hold `LdrLockLoaderLock` across Imports/TLS/DllMain (default on) |
  | `CleanDataDir` | Scrub selected data directories after DllMain (default on) |

  Bits not wired yet (`CloakOptions::*`, `ThreadCreationOptions::*`,
  `ManualMapOptions::LinkModule`) and unknown bits are rejected with
  `ErrorCode::Unsupported` instead of being silently ignored.
- `log` / `log_context` — optional user-defined host-side callback
  `void(LogLevel, std::string_view, void*)`; `log_context` is passed as the
  3rd argument. It runs on the calling host thread during `inject()`
  (validation, allocation, failure, completion); it is never called from the
  target. Empty `LogFn` costs nothing.
- `load_flags` — `dwFlags` for `InjectionType::LoadLibraryX`, which calls
  `kernel32!LoadLibraryExW(path, NULL, load_flags)` (`LoadLibraryFlag`
  bitmask); ignored by other methods. Unknown bits are rejected with
  `ErrorCode::InvalidArgument`.
- `manual_map_metadata_bytes` — ManualMap only. Reserves a page-rounded extra
  range at the tail of the private image allocation (after any embedded
  loader-owned TLS aux block) for caller-owned tracking metadata. A non-zero
  value forces private allocate+copy, because a `SEC_IMAGE` view cannot be
  extended. The range is reported in `InjectionResult::metadata_base` /
  `metadata_size`, mapped `PAGE_READWRITE` (never executable) by the Protect
  stage, and freed together with the image by `release_image`. The CLI uses one
  page (`0x1000`) for its `MetaData` record; reservations above 64 MiB are
  rejected.
- `ShiftModuleBase` — when explicitly enabled for ManualMap, Vein selects a
  system-RNG shift from 64 KiB through 16 MiB, aligned to 64 KiB. RNG failure
  is reported as `ErrorCode::InternalError`; no caller-controlled shift value
  exists. When disabled (the default), the image base equals the allocation
  base and SEC_IMAGE section mapping remains available.

### User-defined log macros (`std::format`)

`include/vein/core/options.hpp` provides parameter-less macros:
`VEIN_LOG(...)` (Info), plus `VEIN_LOG_TRACE`, `VEIN_LOG_DEBUG`,
`VEIN_LOG_INFO`, `VEIN_LOG_WARN`, `VEIN_LOG_ERROR`:

```cpp
VEIN_LOG("Log {}", 1);
VEIN_LOG_ERROR("This Error {}", err_id);
```

- Inside `inject()` the macro resolves the `ScopedLogSink` installed from
  `InjectionParam::log` / `log_context` on the calling thread, so host
  pipeline code (validation, allocation, failure, completion) logs without
  threading a param around.
- Outside `inject()` (or in your own code) the macro uses the global sink
  installed with `vein::set_global_log_sink(fn, ctx)`.
- No sink active => no-op: `std::format` is never evaluated.
- `std::format` runs only when `VEIN_ENABLE_LOG` is compiled in (CMake
  option, default `ON`); with `-DVEIN_ENABLE_LOG=OFF` the macros expand to
  `do {} while (0)` and the arguments are not evaluated.
- Messages are delivered as `string_view` valid only for the duration of
  the callback; copy if you need to retain them.

### `InjectionResult`

Returned on success. On failure the caller gets `Result::err(Error)`
instead; see the error contract below.

| Field | Meaning |
|---|---|
| `image_base_or_module` | Mapped base (ManualMap) or loaded module base / `HMODULE` (loader methods) |
| `module_result` | Raw `DllMain` BOOL return (ManualMap); same module base as above (loader methods) |
| `win32_error` | Target-side last error captured by the execution stub |
| `stage` | Final `MapStage` reached; `MapStage::None` for loader methods |
| `timed_out` | `true` if execution timed out (see `Options::timeout`) |
| `remote_alloc_base` / `remote_alloc_size` | The target allocation this result describes: the mapped image — **still allocated, owned by the caller** (ManualMap, free it with `VirtualFree`/`RemoteMemory::free` when done); the path buffer, already freed after the call (LoadLibraryX, diagnostic only) |
| `remote_alloc_kind` | `PrivateAllocation` or `SectionView` for ManualMap (a non-zero `manual_map_metadata_bytes` forces `PrivateAllocation`) |
| `metadata_base` / `metadata_size` | Page-aligned tail range reserved by `manual_map_metadata_bytes` (zero when none was requested or the placement is not private); freed with the image |
| `import_block_freed`, `loader_tls_unlinked`, `loader_aux_freed`, `released` | `release_image` progress flags, updated in place so a retry after a partial failure resumes at the failed step; `released` makes later calls a no-op success |

### `Result<T>` / `Error` / `ErrorCode` / `MapStage`

```cpp
template <class T>
class Result
{
  static auto ok(T value) -> Result;
  static auto err(Error error) -> Result;
  static auto err(ErrorCode code, std::string message) -> Result;
  [[nodiscard]] auto success() const noexcept -> bool;
  [[nodiscard]] explicit operator bool() const noexcept;
  [[nodiscard]] auto value() const -> const T&;   // valid only on success
  [[nodiscard]] auto value() -> T&;
  [[nodiscard]] auto error() const -> const Error&;
};

struct Error
{
  ErrorCode code{ErrorCode::Ok};
  std::string message{};
  std::int32_t nt_status{0};    // NTSTATUS from the failing operation (0 == none)
  std::uint32_t win32_error{0}; // Win32 error when available
  MapStage stage{MapStage::None};
};
```

`ErrorCode`: `Ok`, `InvalidArgument`, `FileNotFound`, `InvalidImage`,
`ArchMismatch`, `ProcessNotFound`, `AccessDenied`, `Unsupported`,
`UnsupportedCrossBitness`, `RemoteError`, `RemoteAddressOutOfRange`,
`OutOfBounds`, `Timeout`, `InternalError`.

`MapStage` — ManualMap pipeline position (also reported in
`InjectionResult::stage` on success, `MapStage::Done`):

`None` → `Map` (allocate + copy) → `Reloc` (DIR64/HIGHLOW) → `Cookie`
(__security_cookie) → `Imports` (normal + delay) → `Exception`
(x64 `RtlAddFunctionTable`; x86 no-op) → `Tls` (template + callbacks) →
`Protect` (per-section protections) → `DllMain` (DLL_PROCESS_ATTACH) →
`Done`.

On failure `Error.stage` carries the stage that failed, `Error.nt_status`
the shellcode-written NTSTATUS, and `Error.win32_error` the target-side
last error when available (e.g. a FALSE `DllMain` reports stage `DllMain`
with `nt_status` `0xC0000184` `STATUS_DLL_INIT_FAILED`).

### `Image`

```cpp
class Image
{
  static auto load_file(const std::filesystem::path& path) -> Result<Image>;
  static auto from_memory(std::span<const std::uint8_t> data) -> Result<Image>;

  [[nodiscard]] auto source_path() const noexcept -> const std::filesystem::path&;
  [[nodiscard]] auto arch() const noexcept -> Arch;
  [[nodiscard]] auto bytes() const noexcept -> std::span<const std::uint8_t>;
  [[nodiscard]] auto image_base() const noexcept -> std::uint64_t;
  [[nodiscard]] auto size_of_image() const noexcept -> std::uint64_t;
  [[nodiscard]] auto size_of_headers() const noexcept -> std::uint32_t;
  [[nodiscard]] auto entry_point_rva() const noexcept -> std::uint32_t;
  [[nodiscard]] auto sections() const noexcept -> const std::vector<SectionInfo>&;
  [[nodiscard]] auto directory(std::uint32_t id) const noexcept -> DirectoryInfo;
  [[nodiscard]] auto is_dll() const noexcept -> bool;
};
```

Owns the raw PE bytes and validates them (DOS/NT headers, section table,
data directories) before use; truncated/corrupt inputs are rejected with
`ErrorCode::InvalidImage`. `load_file` remembers the source path —
required by `LoadLibraryX` (the target loads by path) and ignored by
`ManualMap` (bytes only). A memory-built image used with `LoadLibraryX`
fails with `InvalidImage`.

### `Process`

```cpp
class Process
{
  static auto open(std::uint32_t pid, std::uint32_t access = 0) -> Result<Process>;
  [[nodiscard]] auto handle() const noexcept -> HANDLE;
  [[nodiscard]] auto pid() const noexcept -> std::uint32_t;
  [[nodiscard]] auto arch() const noexcept -> Arch;
  [[nodiscard]] auto valid() const noexcept -> bool;
  auto detach() noexcept -> UniqueHandle;
};

auto process_arch(HANDLE handle) -> Arch;
```

RAII owner of the target handle. `open(pid, 0)` requests
`CREATE_THREAD | QUERY_INFORMATION | VM_OPERATION | VM_READ | VM_WRITE |
SUSPEND_RESUME`; pid 0 is rejected with `InvalidArgument`, and
`OpenProcess` failures map `ERROR_ACCESS_DENIED` → `AccessDenied`, anything
else → `ProcessNotFound`. Architecture is detected via `IsWow64Process2`
with `IsWow64Process` fallback.

### `RemoteMemory` (`<vein/process/memory.hpp>`)

```cpp
class RemoteMemory
{
  explicit RemoteMemory(const Process& process) noexcept;
  auto read(std::uintptr_t address, void* buffer, std::size_t size) const -> Result<void>;
  auto write(std::uintptr_t address, const void* buffer, std::size_t size) const -> Result<void>;
  auto allocate(std::uintptr_t preferred_base, std::size_t size, std::uint32_t protect) const -> Result<std::uintptr_t>;
  auto allocate_low(std::size_t size, std::uint32_t protect) const -> Result<std::uintptr_t>;
  auto protect(std::uintptr_t address, std::size_t size, std::uint32_t new_protect) const -> Result<std::uint32_t>;
  auto free(std::uintptr_t address) const -> Result<void>;
  [[nodiscard]] auto requires_low_addresses() const noexcept -> bool;
};
```

Target-width helpers over ntdll. `allocate_low` keeps the region below
4 GiB (required for x86 targets and 32-bit hosts addressing x64 targets);
out-of-range addresses are rejected instead of truncated.

### `ProcessesSnapshot` (`<vein/process/snapshot.hpp>`)

```cpp
class ProcessesSnapshot
{
  static auto capture() -> Result<ProcessesSnapshot>;
  [[nodiscard]] auto entries() const noexcept -> const std::vector<ProcessSnapshotInfo>&;
  [[nodiscard]] auto find_process(std::uint32_t pid) const noexcept -> const ProcessSnapshotInfo*;
  [[nodiscard]] auto find_process_by_name(std::wstring_view name) const noexcept -> const ProcessSnapshotInfo*;
};
```

Validated enumeration of all processes/threads
(`NtQuerySystemInformation`); malformed buffers yield an error, never UB.

## Cross-bitness matrix

| Host → Target | LoadLibraryX | ManualMap | NtCreateThreadEx | ThreadHijack |
|---|---|---|---|---|
| x64 → x64 | yes | yes | yes | yes |
| x64 → x86 | yes | yes | yes | yes (WOW64 context) |
| x86 → x86 | yes | yes | yes | yes |
| x86 → x64 | parse only | parse only | **no** — WOW64 cannot create threads in a native x64 target (`STATUS_ACCESS_DENIED`) | **no** — `ErrorCode::UnsupportedCrossBitness` |

Image arch must match target arch (`ErrorCode::ArchMismatch` otherwise).
`LdrLoadDll` follows the same matrix as `LoadLibraryX` (path-based);
`LdrpLoadDll` / `LdrpLoadDllInternal` are `Unsupported` everywhere until the
per-build resolver lands.

## Limitations

- ManualMap TLS is **injection-thread scoped** on the manual path: the stub
  installs the TLS block in the executing thread's slot, runs callbacks +
  `DllMain`, then clears the slot and frees the block. When the internal
  `LdrpHandleTlsData` / `LdrpTlsList` symbols can be resolved from the
  target's PDB (fallback: the exact-build table) and their prologues verify,
  the stub instead adopts loader-owned TLS via a gated `LdrpHandleTlsData`,
  so mapped-image `__declspec(thread)` variables work for threads created
  after the injection too. The `loader_tls_owned` result flag reports which
  path was used.
- Loader-owned TLS uses a host-allocated dummy `LDR_DATA_TABLE_ENTRY` that is
  never linked into `PEB->Ldr`: the stub passes it to the gated
  `LdrpHandleTlsData`, then walks `LdrpTlsList` to find the node the loader
  created for it. What happens to that node depends on the rollback gate:
  - When `LdrpReleaseTlsEntry` was resolved from the same PDB and both
    prologues verified (`loader_tls_rollback_available`), the node's
    `ModuleEntry` is kept (the loader's releaser locates the node through
    it), the dummy page stays resident and is reported in
    `remote_loader_aux_base` / `remote_loader_aux_size`, and
    `release_image` unlinks the node with the loader's own helper before
    unmapping the image.
  - If adoption succeeds but the rollback gate is unavailable, the stub nulls
    `ModuleEntry` and frees the dummy page before `inject` returns; that result
    cannot be safely released and `release_image` returns `Unsupported` without
    unmapping it. When the gate is available, release is retry-safe: completed
    rollback steps are recorded in the mutable `InjectionResult`, and calling
    `release_image` again after success is a no-op success.
  The dummy block placement is `SectionView` -> separate RW allocation, or
  `PrivateAllocation` -> embedded in a page after the image inside the same
  allocation (`remote_alloc_base + Vein-selected shift + round_up(SizeOfImage)`).
  Caller-owned tracking metadata (`manual_map_metadata_bytes`) follows any
  embedded dummy block inside the same allocation; requesting it forces the
  `PrivateAllocation` path and it is reported in `metadata_base` /
  `metadata_size`.
- No cloaking flags (`Options::flags`) yet — header erasing, PEB unlink,
  name scrambling, etc. are not available; unknown flag bits are rejected.
- Internal ntdll loader APIs (`LdrpLoadDll`, `LdrpLoadDllInternal`) return
  `ErrorCode::Unsupported` (no exported entry point; per-build pattern-scan
  resolver not yet implemented).
- x86 ManualMap exception support uses frame-based SEH (no
  `RUNTIME_FUNCTION` table; x86 has none). The fixture's `seh_probe_value`
  / `seh_probe_remote` exports verify that a raised exception is handled in
  the mapped image on x86 (including x64 host -> x86 target, M9.7). x64
  continues to register the mapped image's exception table through
  `RtlAddFunctionTable`.
- Cross-arch x86 host -> x64 target: a WOW64 process cannot create a thread
  in a native x64 target (`NtCreateThreadEx` returns `STATUS_ACCESS_DENIED`),
  so injection/remote execution there is not functional (the image still
  parses and low-allocation helpers exist; the API reports the NTSTATUS error
  explicitly).

## Internals

Not part of the stable API: `vein::codegen` (asmjit module system,
in-target PEB/export resolver, ManualMap shellcode), `vein::remote`
(deployment/execution engine), `vein::nt` (dynamic ntdll resolver). See
`docs/PRD.md` for the design and milestone notes (M0-M9); deferred work
lives in `docs/M8-NOTES.md` (M8 execution methods) and `docs/M9.md`
(M9 status, design facts, and the closed P0-P3 backlog with its accepted
risks).

## License

MIT - see [`LICENSE`](LICENSE). Fetched and installed third-party components
(pepdb, asmjit) keep their own licenses.
