#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string_view>

#include "vein/core/arch.hpp"
#include "vein/core/options.hpp"
#include "vein/core/result.hpp"
#include "vein/export.hpp"
#include "vein/pe/image.hpp"
#include "vein/process/process.hpp"

namespace vein
{

// dwFlags for InjectionType::LoadLibraryX (Options::load_flags), passed to
// kernel32!LoadLibraryExW. Values mirror the Win32 LOAD_LIBRARY_* /
// DONT_RESOLVE_DLL_REFERENCES constants.
enum class LoadLibraryFlag : std::uint32_t
{
  None = 0,
  DontResolveDllReferences = 0x00000001,   // DONT_RESOLVE_DLL_REFERENCES
  AsDataFile = 0x00000002,                 // LOAD_LIBRARY_AS_DATAFILE
  AsImageResource = 0x00000020,            // LOAD_LIBRARY_AS_IMAGE_RESOURCE
  AsDataFileExclusive = 0x00000040,        // LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE
  RequireSignedTarget = 0x00000080,        // LOAD_LIBRARY_REQUIRE_SIGNED_TARGET
  SearchDllLoadDir = 0x00000100,           // LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
  SearchApplicationDir = 0x00000200,       // LOAD_LIBRARY_SEARCH_APPLICATION_DIR
  SearchUserDirs = 0x00000400,             // LOAD_LIBRARY_SEARCH_USER_DIRS
  SearchSystem32 = 0x00000800,             // LOAD_LIBRARY_SEARCH_SYSTEM32
  SearchDefaultDirs = 0x00001000,          // LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
  SafeCurrentDirs = 0x00002000,            // LOAD_LIBRARY_SAFE_CURRENT_DIRS
  SearchSystem32NoForwarder = 0x00004000,  // LOAD_LIBRARY_SEARCH_SYSTEM32_NO_FORWARDER
  OsIntegrityContinuity = 0x00008000,      // LOAD_LIBRARY_OS_INTEGRITY_CONTINUITY
};

enum class InjectionType : std::uint8_t
{
  LoadLibraryX = 0,  // kernel32 LoadLibraryExW(path, NULL, load_flags) via in-target resolver (v1)
  ManualMap = 1,     // full manual mapping pipeline (v1)
  // Value 2 was the removed InjectionType::LoadLibraryExW; LoadLibraryX now
  // performs that call. Existing values stay stable.
  LdrLoadDll = 3,          // ntdll LdrLoadDll via in-target resolver (M7)
  LdrpLoadDll = 4,         // internal ntdll loader API (M7: gated, Unsupported until resolvable)
  LdrpLoadDllInternal = 5  // innermost internal ntdll loader API (M7: gated, Unsupported until resolvable)
};

enum class ExecutionType : std::uint8_t
{
  NtCreateThreadEx = 0,
  ThreadHijack = 1,
};

// How the ManualMap image was placed in the target. SectionView images are
// backed by a SEC_IMAGE section view and must be released with
// NtUnmapViewOfSection (vein::release_image does this automatically);
// PrivateAllocation images are NtAllocateVirtualMemory regions released with
// NtFreeVirtualMemory.
enum class RemoteAllocKind : std::uint8_t
{
  PrivateAllocation = 0,
  SectionView = 1,
};

// On success: union of the per-method outputs. `image_base_or_module` is
// the mapped base (ManualMap) or the HMODULE returned by LoadLibraryExW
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
  // Appended in M9: allocation kind for ManualMap results (LoadLibraryX and
  // LdrLoadDll report PrivateAllocation diagnostics for their freed path/slot
  // buffers). `image_base_or_module` may be above `remote_alloc_base`
  // when Vein's optional base shift is enabled.
  RemoteAllocKind remote_alloc_kind{RemoteAllocKind::PrivateAllocation};
  // Appended in M9.6: true when ManualMap installed TLS through the target
  // loader (dummy LDR_DATA_TABLE_ENTRY + gated LdrpHandleTlsData; the stub
  // nulls the LDRP_TLS_ENTRY.ModuleEntry in LdrpTlsList). The image is then
  // referenced by the target loader TLS node; `release_image` refuses such
  // results until loader-owned TLS rollback exists (P0-1 in docs/M9.md).
  //
  // Dummy-entry block placement:
  //   * SectionView: separate RW allocation that the stub detaches from
  //     LdrpTlsList and the host frees before returning, so the result reports
  //     no aux block (`remote_loader_aux_base` / `remote_loader_aux_size` == 0;
  //     the address would be dangling).
  //   * PrivateAllocation: embedded tail of the image allocation at
  //     `remote_alloc_base + Vein-selected shift + round_up(SizeOfImage, 0x1000)`,
  //     with `remote_alloc_size` including the tail; it stays inside the
  //     resident image allocation and is reported in `remote_loader_aux_*`.
  bool loader_tls_owned{false};
  std::uintptr_t remote_loader_aux_base{0};
  std::size_t remote_loader_aux_size{0};
  // Appended in M9 C2 (P0-1 step 1): the shared loader-owned TLS gate. It
  // reports whether the target's own LdrpHandleTlsData AND LdrpReleaseTlsEntry
  // were resolved from one PDB and their in-memory prologues verified. When
  // true, a target-side rollback of the loader TLS node is available in
  // principle (wired up in C3); when false, `release_image` must keep refusing
  // loader-owned results because it cannot unlink the node safely.
  //
  // These are diagnostics only in C2: no behaviour changes yet.
  bool loader_tls_rollback_available{false};
  // RVAs inside the target ntdll of the two gated functions (0 when the gate
  // is closed or the symbol is unavailable).
  std::uint32_t loader_handle_tls_rva{0};
  std::uint32_t loader_release_tls_rva{0};
  // Appended in M9 C3 (P0-1 step 2): everything `release_image` needs to roll
  // the loader-owned TLS node back in the target BEFORE unmapping the image.
  // All zero unless `loader_tls_owned && loader_tls_rollback_available`.
  //
  // `loader_tls_entry` is the dummy LDR_DATA_TABLE_ENTRY the target loader node
  // still references (LDRP_TLS_ENTRY.ModuleEntry). The mapping stub deliberately
  // keeps that field intact on the rollback path, because LdrpReleaseTlsEntry
  // locates the node *by* it; the dummy block is therefore kept resident and is
  // reported in `remote_loader_aux_*` (embedded in the image allocation, or a
  // separate allocation when `loader_aux_separate` is true).
  std::uintptr_t loader_tls_entry{0};
  std::uintptr_t loader_release_tls{0};      // verified &LdrpReleaseTlsEntry
  std::uint64_t loader_release_prologue{0};  // prologue bytes the stub re-checks
  std::uintptr_t loader_ntdll_base{0};
  std::uint64_t loader_ntdll_size{0};
  std::uintptr_t loader_release_slot{0};  // host-owned u32 NTSTATUS out
  bool loader_aux_separate{false};        // dummy block is its own allocation
  // Appended in M9 C4 (P1-2): host-owned unload bookkeeping block
  // (codegen::ManualMapUnloadState). `release_image` runs the target-side
  // unload (RtlDeleteFunctionTable + FreeLibrary of the modules this
  // injection loaded) through it before unmapping, and frees the block.
  // Zero for non-ManualMap results.
  std::uintptr_t import_rollback_block{0};
  // Appended in M9 C4 (P1-3): the host-side Cleanup pass (header directory
  // scrub / final protection) failed AFTER the module was fully mapped and
  // DllMain succeeded. The injection still returns a result (stage ==
  // MapStage::Cleanup) that owns the image, so the caller can keep using it or
  // release_image() it - `code` is ErrorCode::Ok when cleanup succeeded.
  Error cleanup_error{};
  // Appended for M9 audit follow-up: release_image progress flags. Each step
  // that completes is recorded here so a retry after a partial failure resumes
  // at the failed step instead of re-running steps whose remote allocations
  // may already be freed. `released` is set once the image itself is gone;
  // calling release_image again on such a result is a no-op success.
  bool import_block_freed{false};
  bool loader_tls_unlinked{false};
  bool loader_aux_freed{false};
  bool released{false};
  // Appended for caller-owned ManualMap metadata tracking: page-aligned tail
  // of the private image allocation reserved by
  // InjectionOptions::manual_map_metadata_bytes. Zero when none was requested
  // (or for non-private allocations). Freed together with the image.
  std::uintptr_t metadata_base{0};
  std::size_t metadata_size{0};
};

// Releases the ManualMap image described by `result` (NtUnmapViewOfSection
// for SectionView, NtFreeVirtualMemory for PrivateAllocation at
// remote_alloc_base). Only call for a successful ManualMap result; LoadLibraryX
// and loader results own no live image. `result` is updated in place with the
// steps that completed, so calling release_image again (after a failure or
// after success) is safe: completed steps are skipped and the final unmap is
// not repeated.
VEIN_API Result<void> release_image(Process& process, InjectionResult& result);

namespace detail
{
struct NoPidTag
{
};
}  // namespace detail

// ---------------------------------------------------------------------------
// InjectionParam: aggregate request for the single-call API
//
//   vein::InjectionParam param{
//       .pid = pid,
//       .image = image,
//       .method = vein::InjectionType::LoadLibraryX,
//       .execution_type = vein::ExecutionType::NtCreateThreadEx,
//       .timeout = std::chrono::milliseconds{3000},
//       .user_data = reinterpret_cast<std::uintptr_t>(&state),
//       .log = [](vein::LogLevel level, std::string_view msg, void* ctx) { ... },
//   };
//   auto result = vein::inject(param);
//
// The option fields (`timeout`, `user_data`, `options`, `load_flags`,
// `log`, `log_context`) are the same set as `InjectionOptions`
// and are forwarded verbatim; `using Options = InjectionOptions` remains as
// the options payload type. `image` is stored by value (Image's copy
// constructor deep-copies the file bytes), so the param may outlive the
// Result<Image> it was built from.
// ---------------------------------------------------------------------------
struct InjectionParam
{
  // --- target selection ---------------------------------------------------
  // Use `pid` OR `process`; when `process` is non-null it wins and `pid` is
  // ignored. The Process overload lets a caller reuse one open handle.
  std::uint32_t pid{0};
  Process* process{nullptr};

  // --- image --------------------------------------------------------------
  Image image{};

  // --- injection/execution method -----------------------------------------
  // `method` is the primary field; `injection_type` is an accepted alias
  // (which one is set wins; both set -> `method`). Default: LoadLibraryX.
  std::optional<InjectionType> method{};
  std::optional<InjectionType> injection_type{};
  // Thread creation method. Default: NtCreateThreadEx.
  std::optional<ExecutionType> execution_type{};

  // --- option fields (mirrors InjectionOptions) ---------------------------
  std::chrono::milliseconds timeout{5000};
  std::uintptr_t user_data{0};               // DllMain lpReserved (ManualMap)
  OptionsType options{0};                    // 0 == kDefaultManualMapOptions
  std::uint32_t load_flags{0};               // LoadLibraryX -> kernel32!LoadLibraryExW dwFlags
  std::size_t manual_map_metadata_bytes{0};  // ManualMap private tail reserve
  LogFn log{};
  void* log_context{nullptr};

  // Legacy compatibility (pre-InjectionParam): `dllmain_reserved` wins over
  // `user_data` when non-zero, `flags` is used when `options` is 0.
  std::uintptr_t dllmain_reserved{0};
  std::uint32_t flags{0};

  // --- resolved views -----------------------------------------------------
  [[nodiscard]] auto resolved_method() const noexcept -> InjectionType
  {
    if (method)
      return *method;
    if (injection_type)
      return *injection_type;
    return InjectionType::LoadLibraryX;
  }
  [[nodiscard]] auto resolved_execution() const noexcept -> ExecutionType
  {
    return execution_type.value_or(ExecutionType::NtCreateThreadEx);
  }
  [[nodiscard]] auto options_view() const noexcept -> InjectionOptions
  {
    InjectionOptions out{};
    out.timeout = timeout;
    out.user_data = user_data;
    out.options = options;
    out.load_flags = load_flags;
    out.manual_map_metadata_bytes = manual_map_metadata_bytes;
    out.log = log;
    out.log_context = log_context;
    out.dllmain_reserved = dllmain_reserved;
    out.flags = flags;
    return out;
  }
};

// Single-call API: `inject(param)`. Uses `param.process` when set, otherwise
// opens `param.pid` (and closes it before returning).
VEIN_API Result<InjectionResult> inject(const InjectionParam& param);

// Fluent request builder. The Process reference is non-owning and must remain
// alive until inject() returns. If both pid() and process() are called, the
// last target setter wins.
class InjectionBuilder
{
 public:
  VEIN_API auto pid(std::uint32_t value) -> InjectionBuilder&;
  VEIN_API auto process(Process& value) -> InjectionBuilder&;
  VEIN_API auto image(const Image& value) -> InjectionBuilder&;
  VEIN_API auto method(InjectionType value) -> InjectionBuilder&;
  VEIN_API auto execution_type(ExecutionType value) -> InjectionBuilder&;
  VEIN_API auto timeout(std::chrono::milliseconds value) -> InjectionBuilder&;
  VEIN_API auto user_data(std::uintptr_t value) -> InjectionBuilder&;
  VEIN_API auto options(OptionsType value) -> InjectionBuilder&;
  VEIN_API auto load_flags(std::uint32_t value) -> InjectionBuilder&;
  VEIN_API auto manual_map_metadata_bytes(std::size_t value) -> InjectionBuilder&;
  VEIN_API auto log(LogFn callback, void* context = nullptr) -> InjectionBuilder&;

  [[nodiscard]] VEIN_API auto inject() const -> Result<InjectionResult>;

 private:
  InjectionParam param_{};
};

}  // namespace vein
