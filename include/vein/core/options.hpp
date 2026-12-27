#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <functional>
#include <string>
#include <string_view>
#include <utility>

#include "vein/export.hpp"

namespace vein
{

// ---------------------------------------------------------------------------
// Bitmask option model (ported from the legacy Injector core/options.hpp).
//
// Compose bits with make_options(...) / set_option(...); test them with
// has_option(...). Bits are stable: append new enum entries at the end,
// never renumber existing ones (the value IS the bit index).
// ---------------------------------------------------------------------------
using OptionsType = std::uint32_t;
using OptionBits = OptionsType;

enum class CloakOptions : std::uint8_t
{
  EraseHeader = 0,
  FakeHeader,
  UnlinkFromPeb,
  ThreadCreatedCloaked,
  ScrambleDllName,
  LoadDllCopy,
  HijackHandle,
};

// Legacy spelling kept for source compatibility with the old project.
using CloackOptions = CloakOptions;

enum class ThreadCreationOptions : std::uint8_t
{
  FakeStartAddress = 8,
  HideFromDebugger,
  SkipThreadAttach,
  FakeTebClientId,
};

enum class ManualMapOptions : std::uint8_t
{
  MapFromMemory = 12,
  ShiftModuleBase,
  NoResolveImport,
  NoResolveDelayImport,
  NoExcuteTls,
  NoEnableExceptions,
  NoSetPageProtections,
  NoRunDllMain,
  RunUnderLdrLock,
  CleanDataDir,
  LinkModule,
};

template <class... Args>
constexpr auto set_option(OptionsType opt, Args&&... args) -> OptionsType
{
  ((opt |= (1u << static_cast<OptionsType>(std::forward<Args>(args)))), ...);
  return opt;
}

template <class... Args>
constexpr auto unset_option(OptionsType opt, Args&&... args) -> OptionsType
{
  ((opt &= ~(1u << static_cast<OptionsType>(std::forward<Args>(args)))), ...);
  return opt;
}

template <class... Args>
constexpr auto make_options(Args&&... args) -> OptionsType
{
  return set_option(0u, std::forward<Args>(args)...);
}

constexpr auto has_option(OptionsType opt, auto option) -> bool
{
  return (opt & (1u << static_cast<OptionsType>(option))) != 0;
}

// Default ManualMap feature set: the v1/M9 pipeline behaviour. Base shifting
// is opt-in; Vein chooses its internal shift when requested. Cloaking and
// thread-creation bits are NOT in this set (they are unsupported anyway).
// `InjectionOptions::options == 0` means "use these defaults"; composing any
// explicit bitmask replaces them, so start from this value if you only want
// to change one bit:
//   auto bits = vein::unset_option(vein::kDefaultManualMapOptions,
//                                  vein::ManualMapOptions::CleanDataDir);
inline constexpr OptionsType kDefaultManualMapOptions =
    make_options(ManualMapOptions::RunUnderLdrLock, ManualMapOptions::CleanDataDir);

// Bits that toggle a ManualMap pipeline stage/branch and are wired in M10.
inline constexpr OptionsType kManualMapOptionsMask =
    make_options(ManualMapOptions::MapFromMemory, ManualMapOptions::ShiftModuleBase, ManualMapOptions::NoResolveImport,
                 ManualMapOptions::NoResolveDelayImport, ManualMapOptions::NoExcuteTls,
                 ManualMapOptions::NoEnableExceptions, ManualMapOptions::NoSetPageProtections,
                 ManualMapOptions::NoRunDllMain, ManualMapOptions::RunUnderLdrLock, ManualMapOptions::CleanDataDir);
static_assert(static_cast<OptionsType>(ManualMapOptions::RunUnderLdrLock) == 20,
              "RunUnderLdrLock bit index matches shellcode kOptRunUnderLdrLock");

// Bits that exist in the enums but have no pipeline behind them yet. They are
// rejected with ErrorCode::Unsupported instead of being silently ignored.
inline constexpr OptionsType kUnsupportedOptionsMask =
    (make_options(CloakOptions::EraseHeader, CloakOptions::FakeHeader, CloakOptions::UnlinkFromPeb,
                  CloakOptions::ThreadCreatedCloaked, CloakOptions::ScrambleDllName, CloakOptions::LoadDllCopy,
                  CloakOptions::HijackHandle) |
     make_options(ThreadCreationOptions::FakeStartAddress, ThreadCreationOptions::HideFromDebugger,
                  ThreadCreationOptions::SkipThreadAttach, ThreadCreationOptions::FakeTebClientId) |
     make_options(ManualMapOptions::LinkModule));

inline constexpr OptionsType kKnownOptionsMask = kManualMapOptionsMask;

// Severity tag for the user-defined log callback.
enum class LogLevel : std::uint8_t
{
  Trace = 0,
  Debug,
  Info,
  Warn,
  Error,
};

// User-defined host-side diagnostic callback:
//   void(LogLevel level, std::string_view message, void* user_context)
// `user_context` is `InjectionOptions::log_context`. It runs on the calling
// host thread during inject(); it is never called from the target process and
// receives no target pointers. Leaving it empty costs nothing.
//
// Messages are built with std::format by the VEIN_LOG* macros below.
using LogFn = std::function<void(LogLevel, std::string_view, void*)>;

// ---------------------------------------------------------------------------
// InjectionOptions: the option payload of an injection (everything that is
// not the target/image selection). The aggregate request struct
// `vein::InjectionParam` (vein.hpp) flattens these fields so it can be built
// with designated initializers.
// ---------------------------------------------------------------------------
struct InjectionOptions
{
  std::chrono::milliseconds timeout{5000};

  // User-defined value passed as `lpReserved` to the in-target
  // DllMain(HINSTANCE, DLL_PROCESS_ATTACH, reserved) during ManualMap.
  // TLS callbacks keep Reserved == nullptr (loader behaviour), matching the
  // real loader.
  std::uintptr_t user_data{0};

  // Bitmask of CloakOptions / ThreadCreationOptions / ManualMapOptions
  // (see make_options). 0 = kDefaultManualMapOptions.
  OptionsType options{0};

  // LoadLibraryExW (InjectionType::LoadLibraryExW): dwFlags passed to
  // LoadLibraryExW (LoadLibraryFlag bitmask). Ignored by other methods.
  std::uint32_t load_flags{0};

  // ManualMap only: extra bytes reserved at the tail of the private image
  // allocation for caller-owned tracking metadata. Non-zero requests force
  // the allocate+copy path (SEC_IMAGE section views cannot be extended), and
  // the rounded-up page range is reported back in
  // InjectionResult::metadata_base/metadata_size. The range is mapped
  // PAGE_READWRITE by the normal Protect stage and freed together with the
  // image by release_image.
  std::size_t manual_map_metadata_bytes{0};

  // Optional user-defined host-side log callback and its opaque context.
  LogFn log{};
  void* log_context{nullptr};

  // --- Legacy field names (pre-InjectionParam) ---------------------------
  // `dllmain_reserved` was the old name of `user_data`; if it is non-zero it
  // wins, so old code that sets the legacy field keeps working.
  std::uintptr_t dllmain_reserved{0};
  // `flags` was the old reserved bitmask slot; used when `options` is 0.
  std::uint32_t flags{0};
};

using Options = InjectionOptions;

inline auto resolved_user_data(const InjectionOptions& p) noexcept -> std::uintptr_t
{
  return p.dllmain_reserved != 0 ? p.dllmain_reserved : p.user_data;
}

// Effective ManualMap bitmask:
//   * options != 0    -> exactly those bits,
//   * else flags != 0 -> legacy `flags` slot,
//   * else            -> kDefaultManualMapOptions.
inline auto resolved_option_bits(const InjectionOptions& p) noexcept -> OptionsType
{
  if (p.options != 0)
    return p.options;
  if (p.flags != 0)
    return p.flags;
  return kDefaultManualMapOptions;
}

inline auto has_option(const InjectionOptions& p, auto option) noexcept -> bool
{
  return has_option(resolved_option_bits(p), option);
}

// Defined by CMake (VEIN_ENABLE_LOG option) as 0/1. Consumers that build the
// header outside CMake get logging enabled by default.
#ifndef VEIN_ENABLE_LOG
#define VEIN_ENABLE_LOG 1
#endif

// Float/severity helpers -----------------------------------------------------
// LogSink carries the active callback + opaque context. There are two ways a
// sink becomes active:
//   1. Scoped (thread-local): `inject()` installs `ScopedLogSink(options.log,
//      options.log_context)` for the duration of the call, so every
//      VEIN_LOG*() emitted anywhere on that host thread (validation,
//      allocation, failure, completion) reaches the caller's callback without
//      threading a param through every function.
//   2. Global: `set_global_log_sink(fn, ctx)` (useful for your own code that
//      wants to use the same macros/message format).
// If neither is set, the macros are cheap no-ops (no std::format is run).
struct LogSink
{
  LogFn fn{};
  void* context{nullptr};

  [[nodiscard]] explicit operator bool() const noexcept
  {
    return static_cast<bool>(fn);
  }
};

VEIN_API auto thread_log_sink() noexcept -> LogSink&;

VEIN_API auto global_log_sink() noexcept -> LogSink&;

VEIN_API void set_global_log_sink(LogFn fn, void* context = nullptr);

// Sink resolved for the current host thread: thread-local scoped sink wins,
// otherwise the global sink. Empty means logging is off for this call.
VEIN_API auto active_log_sink() noexcept -> LogSink&;

VEIN_API auto log_active() noexcept -> bool;

// Installs a sink on the calling thread for the lifetime of the guard and
// restores the previous one on destruction. Nested guards stack naturally.
class ScopedLogSink
{
 public:
  VEIN_API ScopedLogSink(LogFn fn, void* context = nullptr);

  ScopedLogSink(const ScopedLogSink&) = delete;
  ScopedLogSink& operator=(const ScopedLogSink&) = delete;

  VEIN_API ~ScopedLogSink();

 private:
  LogSink previous_{};
  bool armed_{false};
};

// Emits an already-formatted message to the active sink (parameter-less form
// used by the VEIN_LOG* macros) or to the explicit callback of `param` (used
// by host code that already holds the InjectionParam).
VEIN_API void emit_log(LogLevel level, std::string_view message);

inline void log_message(const InjectionOptions& p, LogLevel level, std::string_view message)
{
  if (p.log)
    p.log(level, message, p.log_context);
  else
    emit_log(level, message);
}

// ---------------------------------------------------------------------------
// User-defined logging macros (std::format based, no parameter needed).
//
//   VEIN_LOG("Log {}", 1);                      // Info severity
//   VEIN_LOG_ERROR("This Error {}", err_id);    // Error severity
//   VEIN_LOG_DEBUG("base=0x{:X}", base);
//
// Sink resolution: the ScopedLogSink installed by inject() (from
// InjectionOptions::log / log_context) on this thread, else the global sink
// installed with set_global_log_sink(). When no sink is active the format
// string and arguments are not evaluated at all.
//
// With the CMake option VEIN_ENABLE_LOG=OFF the macros expand to
// `do {} while (0)` (no formatting, no unused-parameter warnings).
//
// Messages are visible only during the callback call (string_view): copy if
// you need to retain them. The macros are host-side only; never emit them
// from in-target code.
// ---------------------------------------------------------------------------
#if VEIN_ENABLE_LOG
#define VEIN_LOG(...)                                                     \
  do                                                                      \
  {                                                                       \
    if (::vein::log_active())                                             \
      ::vein::emit_log(::vein::LogLevel::Info, std::format(__VA_ARGS__)); \
  } while (0)
#define VEIN_LOG_AT(level, ...)                            \
  do                                                       \
  {                                                        \
    if (::vein::log_active())                              \
      ::vein::emit_log((level), std::format(__VA_ARGS__)); \
  } while (0)
#else
#define VEIN_LOG(...) \
  do                  \
  {                   \
  } while (0)
#define VEIN_LOG_AT(level, ...) \
  do                            \
  {                             \
  } while (0)
#endif

#define VEIN_LOG_TRACE(...) VEIN_LOG_AT(::vein::LogLevel::Trace, __VA_ARGS__)
#define VEIN_LOG_DEBUG(...) VEIN_LOG_AT(::vein::LogLevel::Debug, __VA_ARGS__)
#define VEIN_LOG_INFO(...) VEIN_LOG_AT(::vein::LogLevel::Info, __VA_ARGS__)
#define VEIN_LOG_WARN(...) VEIN_LOG_AT(::vein::LogLevel::Warn, __VA_ARGS__)
#define VEIN_LOG_ERROR(...) VEIN_LOG_AT(::vein::LogLevel::Error, __VA_ARGS__)

}  // namespace vein
