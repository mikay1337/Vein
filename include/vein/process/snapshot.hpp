#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "vein/core/result.hpp"
#include "vein/export.hpp"

namespace vein
{

struct ThreadSnapshotInfo
{
  std::uint32_t tid{0};
  std::uintptr_t start_address{0};
  std::int32_t base_priority{0};
  std::uint32_t thread_state{0};  // KTHREAD_STATE
  std::uint32_t wait_reason{0};   // KWAIT_REASON
  std::uint32_t wait_time{0};
};

struct ProcessSnapshotInfo
{
  std::uint32_t pid{0};
  std::uint32_t parent_pid{0};
  std::wstring image_name{};
  std::vector<ThreadSnapshotInfo> threads{};
};

// Validated snapshot of all processes/threads (NtQuerySystemInformation,
// SystemProcessInformation). Layout is parsed via explicit host-bitness
// offsets with bounds checks; malformed/truncated buffers yield an error
// instead of undefined behaviour.
class ProcessesSnapshot
{
 public:
  ProcessesSnapshot() = default;

  VEIN_API static auto capture() -> Result<ProcessesSnapshot>;

  [[nodiscard]] auto entries() const noexcept -> const std::vector<ProcessSnapshotInfo>&
  {
    return entries_;
  }
  [[nodiscard]] auto size() const noexcept -> std::size_t
  {
    return entries_.size();
  }
  [[nodiscard]] auto empty() const noexcept -> bool
  {
    return entries_.empty();
  }

  [[nodiscard]] VEIN_API auto find_process(std::uint32_t pid) const noexcept -> const ProcessSnapshotInfo*;
  // Case-insensitive exact match on image name (e.g. L"notepad.exe").
  [[nodiscard]] VEIN_API auto find_process_by_name(std::wstring_view name) const noexcept -> const ProcessSnapshotInfo*;

 private:
  std::vector<ProcessSnapshotInfo> entries_{};
};

}  // namespace vein
