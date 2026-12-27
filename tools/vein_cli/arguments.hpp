#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "vein/core/options.hpp"
#include "vein/vein.hpp"

namespace vein::cli
{

enum class TargetKind : std::uint8_t
{
  None,
  Pid,
  Name,
};

struct Arguments
{
  TargetKind target_kind{TargetKind::None};
  std::uint32_t pid{0};
  std::wstring target_name{};
  std::wstring path{};
  std::uintptr_t base{0};  // optional -base image base for unload
  bool base_explicit{false};
  InjectionType method{InjectionType::LoadLibraryX};
  ExecutionType execution_type{ExecutionType::NtCreateThreadEx};
  std::uint32_t timeout_ms{5000};
  std::uintptr_t user_data{0};
  std::uint32_t load_flags{0};
  OptionsType options{0};
  bool options_explicit{false};
  bool full_memory{false};
  bool verbose{false};
  bool unload{false};
  bool help{false};
};

struct ParseResult
{
  Arguments arguments{};
  std::string error{};

  [[nodiscard]] auto success() const noexcept -> bool
  {
    return error.empty();
  }
};

[[nodiscard]] auto parse_arguments(std::span<const std::wstring_view> args) -> ParseResult;
[[nodiscard]] auto usage() -> std::string_view;

}  // namespace vein::cli
