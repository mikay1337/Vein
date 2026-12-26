#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>

namespace vein
{

enum class ErrorCode : std::uint32_t
{
  Ok = 0,
  InvalidArgument,
  FileNotFound,
  InvalidImage,
  ArchMismatch,
  ProcessNotFound,
  AccessDenied,
  Unsupported,
  UnsupportedCrossBitness,
  RemoteError,
  RemoteAddressOutOfRange,
  OutOfBounds,
  Timeout,
  InternalError,
};

// ManualMap pipeline stages (written into Error.stage / InjectionResult.stage
// by the in-target shellcode as it progresses; 0 == none yet).
enum class MapStage : std::uint32_t
{
  None = 0,
  Map = 1,        // host-side: allocate + copy headers/sections
  Reloc = 2,      // DIR64 (x64) / HIGHLOW (x86)
  Cookie = 3,     // __security_cookie regeneration
  Imports = 4,    // normal + delay imports
  Exception = 5,  // x64: RtlAddFunctionTable (x86: no-op, conservative)
  Tls = 6,        // TLS template + callbacks (manual current-thread setup)
  Protect = 7,    // per-section NtProtectVirtualMemory + header RO
  DllMain = 8,    // DLL_PROCESS_ATTACH
  Done = 9,       // success
  // M9 append-only stages (FR-14). These are labels, not a numeric pipeline
  // order; old numeric values 0-9 are unchanged.
  SectionMap = 10,  // host: SEC_IMAGE section view mapping (fallback copy)
  LoaderLock = 11,  // in-target loader lock held across Imports/TLS/DllMain
  LoaderTls = 12,   // loader-owned TLS (exact-build gated)
  Cleanup = 13,     // post-DllMain header clean / final protection
};

struct Error
{
  ErrorCode code{ErrorCode::Ok};
  std::string message{};
  std::int32_t nt_status{0};  // NTSTATUS (0 == success)
  std::uint32_t win32_error{0};
  // ManualMap pipeline stage reached (MapStage::None == not applicable).
  MapStage stage{MapStage::None};
};

template <class T>
class Result
{
 public:
  Result() = default;

  static auto ok(T value) -> Result
  {
    Result r;
    r.value_ = std::move(value);
    return r;
  }

  static auto err(Error error) -> Result
  {
    Result r;
    r.error_ = std::move(error);
    return r;
  }

  static auto err(ErrorCode code, std::string message) -> Result
  {
    return err(Error{code, std::move(message), 0, 0});
  }

  [[nodiscard]] auto success() const noexcept -> bool
  {
    return value_.has_value();
  }
  [[nodiscard]] explicit operator bool() const noexcept
  {
    return success();
  }

  [[nodiscard]] auto value() const -> const T&
  {
    return *value_;
  }
  [[nodiscard]] auto value() -> T&
  {
    return *value_;
  }

  [[nodiscard]] auto error() const -> const Error&
  {
    return error_;
  }

 private:
  std::optional<T> value_{};
  Error error_{};
};

template <>
class Result<void>
{
 public:
  Result() = default;

  static auto ok() -> Result
  {
    return Result{true};
  }

  static auto err(Error error) -> Result
  {
    Result r{false};
    r.error_ = std::move(error);
    return r;
  }

  static auto err(ErrorCode code, std::string message) -> Result
  {
    return err(Error{code, std::move(message), 0, 0});
  }

  [[nodiscard]] auto success() const noexcept -> bool
  {
    return success_;
  }
  [[nodiscard]] explicit operator bool() const noexcept
  {
    return success_;
  }

  [[nodiscard]] auto error() const -> const Error&
  {
    return error_;
  }

 private:
  explicit Result(bool success) : success_(success)
  {
  }

  bool success_{false};
  Error error_{};
};

}  // namespace vein
