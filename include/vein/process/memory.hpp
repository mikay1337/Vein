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
  explicit RemoteMemory(const Process& process) noexcept
      : process_(process.handle()), target_arch_(process.arch())
  {
  }

  auto read(std::uintptr_t address, void* buffer, std::size_t size) const -> Result<void>;
  auto write(std::uintptr_t address, const void* buffer, std::size_t size) const -> Result<void>;

  auto allocate(std::uintptr_t preferred_base, std::size_t size, std::uint32_t protect) const
      -> Result<std::uintptr_t>;
  // Allocates below 4 GiB so that a 32-bit host (or x64 host targeting x86)
  // can safely address the region. Required by the cross-bitness matrix.
  auto allocate_low(std::size_t size, std::uint32_t protect) const -> Result<std::uintptr_t>;
  auto protect(std::uintptr_t address, std::size_t size, std::uint32_t new_protect) const -> Result<std::uint32_t>;
  auto free(std::uintptr_t address) const -> Result<void>;

  // Maps a section (e.g. a SEC_IMAGE section created from the DLL file) into
  // the target process. expected_size is validated against the view size the
  // kernel reports. Returns the view base address; release with unmap_view.
  auto map_view(HANDLE section, std::size_t expected_size, std::uint32_t protect) const
      -> Result<std::uintptr_t>;
  auto unmap_view(std::uintptr_t base) const -> Result<void>;

  [[nodiscard]] auto handle() const noexcept -> HANDLE { return process_; }
  [[nodiscard]] auto target_arch() const noexcept -> Arch { return target_arch_; }
  // True when remote addresses must stay below 4 GiB: target is x86, or the
  // host is 32-bit (host pointers cannot represent >= 4 GiB anyway).
  [[nodiscard]] auto requires_low_addresses() const noexcept -> bool;

 private:
  [[nodiscard]] auto fits_target_pointer(std::uintptr_t address) const noexcept -> bool;
  [[nodiscard]] auto fits_low_range(std::uintptr_t address) const noexcept -> bool;

  HANDLE process_{nullptr};
  Arch target_arch_{Arch::Unknown};
};

}  // namespace vein
