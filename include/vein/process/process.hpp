#pragma once

#include <Windows.h>

#include <cstdint>

#include "vein/core/arch.hpp"
#include "vein/core/handle.hpp"
#include "vein/core/result.hpp"
#include "vein/export.hpp"

namespace vein
{

class Process
{
 public:
  Process() = default;

  VEIN_API static auto open(std::uint32_t pid, std::uint32_t access = 0) -> Result<Process>;

  [[nodiscard]] auto handle() const noexcept -> HANDLE
  {
    return handle_.get();
  }
  [[nodiscard]] auto pid() const noexcept -> std::uint32_t
  {
    return pid_;
  }
  [[nodiscard]] auto arch() const noexcept -> Arch
  {
    return arch_;
  }
  [[nodiscard]] auto valid() const noexcept -> bool
  {
    return handle_ != nullptr;
  }

  auto detach() noexcept -> UniqueHandle
  {
    auto h = std::move(handle_);
    pid_ = 0;
    return h;
  }

 private:
  UniqueHandle handle_{};
  std::uint32_t pid_{0};
  Arch arch_{Arch::Unknown};
};

// Detect the architecture of a process handle.
VEIN_API auto process_arch(HANDLE handle) -> Arch;

}  // namespace vein
