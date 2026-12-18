#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>

namespace vein {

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

struct Error
{
  ErrorCode code{ErrorCode::Ok};
  std::string message{};
  std::int32_t nt_status{0};  // NTSTATUS (0 == success)
  std::uint32_t win32_error{0};
  std::uint32_t stage{0};  // ManualMap stage (see MapStage), 0 == none yet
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

  [[nodiscard]] auto success() const noexcept -> bool { return value_.has_value(); }
  [[nodiscard]] explicit operator bool() const noexcept { return success(); }

  [[nodiscard]] auto value() const -> const T& { return *value_; }
  [[nodiscard]] auto value() -> T& { return *value_; }

  [[nodiscard]] auto error() const -> const Error& { return error_; }

 private:
  std::optional<T> value_{};
  Error error_{};
};

template <>
class Result<void>
{
 public:
  Result() = default;

  static auto ok() -> Result { return Result{true}; }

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

  [[nodiscard]] auto success() const noexcept -> bool { return success_; }
  [[nodiscard]] explicit operator bool() const noexcept { return success_; }

  [[nodiscard]] auto error() const -> const Error& { return error_; }

 private:
  explicit Result(bool success) : success_(success) {}

  bool success_{false};
  Error error_{};
};

}  // namespace vein
