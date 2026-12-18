#pragma once

#include <Windows.h>

#include <cstddef>
#include <cstdint>
#include <span>

#include "vein/core/arch.hpp"
#include "vein/core/result.hpp"
#include "vein/process/process.hpp"

namespace vein
{

// Remote memory helpers bound to a Process. All operations report NTSTATUS on
// failure through Error.nt_status.
class RemoteMemory
{
 public:
  explicit RemoteMemory(const Process& process) noexcept : process_(process.handle()) {}

  auto read(std::uintptr_t address, void* buffer, std::size_t size) const -> Result<void>;
  auto write(std::uintptr_t address, const void* buffer, std::size_t size) const -> Result<void>;

  auto allocate(std::uintptr_t preferred_base, std::size_t size, std::uint32_t protect) const
      -> Result<std::uintptr_t>;
  auto protect(std::uintptr_t address, std::size_t size, std::uint32_t new_protect) const -> Result<std::uint32_t>;
  auto free(std::uintptr_t address) const -> Result<void>;

  [[nodiscard]] auto handle() const noexcept -> HANDLE { return process_; }

 private:
  HANDLE process_{nullptr};
};

}  // namespace vein
