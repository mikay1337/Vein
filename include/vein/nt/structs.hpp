#pragma once

#include <cstdint>

namespace vein::nt
{

using NtStatus = std::int32_t;

inline constexpr NtStatus kStatusSuccess = 0;
inline constexpr NtStatus kStatusInfoLengthMismatch = static_cast<NtStatus>(0xC0000004u);

struct ClientId
{
  void* UniqueProcess{nullptr};
  void* UniqueThread{nullptr};
};

struct UnicodeString
{
  std::uint16_t Length{0};
  std::uint16_t MaximumLength{0};
  wchar_t* Buffer{nullptr};
};

// Minimal SYSTEM_PROCESS_INFORMATION layout (field offsets vary by Windows version;
// only the fields Vein uses are modeled here).
struct SystemThreadInformation
{
  std::int64_t KernelTime{0};
  std::int64_t UserTime{0};
  std::int64_t CreateTime{0};
  std::uint32_t WaitTime{0};
  void* StartAddress{nullptr};
  ClientId ClientId{};
  std::int32_t Priority{0};          // KPRIORITY
  std::int32_t BasePriority{0};      // KPRIORITY
  std::uint32_t ContextSwitches{0};
  std::uint32_t ThreadState{0};      // KTHREAD_STATE
  std::uint32_t WaitReason{0};       // KWAIT_REASON
};

struct SystemProcessInformation
{
  std::uint32_t NextEntryOffset{0};
  std::uint32_t NumberOfThreads{0};
  std::int64_t Reserved1[3]{};  // LARGE_INTEGER[3] (24 bytes on both x86 and x64)
  std::int64_t CreateTime{0};
  std::int64_t UserTime{0};
  std::int64_t KernelTime{0};
  UnicodeString ImageName{};
  std::int32_t BasePriority{0};
  void* UniqueProcessId{nullptr};
  void* InheritedFromUniqueProcessId{nullptr};
  std::uint32_t HandleCount{0};
  std::uint32_t SessionId{0};
  std::uintptr_t PageDirectoryBase{0};
  // Followed by: PeakVirtualSize, VirtualSize, ... PageFaultCount,
  // WorkingSetSize, QuotaPeakPagedPoolUsage, ..., PrivatePageCount,
  // ReadOperationCount, ..., OtherTransferCount, then Threads[].
  std::uintptr_t PeakVirtualSize{0};
  std::uintptr_t VirtualSize{0};
  std::uint32_t PageFaultCount{0};
  std::uintptr_t PeakWorkingSetSize{0};
  std::uintptr_t WorkingSetSize{0};
  std::uintptr_t QuotaPeakPagedPoolUsage{0};
  std::uintptr_t QuotaPagedPoolUsage{0};
  std::uintptr_t QuotaPeakNonPagedPoolUsage{0};
  std::uintptr_t QuotaNonPagedPoolUsage{0};
  std::uintptr_t PageFileUsage{0};
  std::uintptr_t PeakPageFileUsage{0};
  std::uintptr_t PrivatePageCount{0};
  std::int64_t ReadOperationCount{0};
  std::int64_t WriteOperationCount{0};
  std::int64_t OtherOperationCount{0};
  std::int64_t ReadTransferCount{0};
  std::int64_t WriteTransferCount{0};
  std::int64_t OtherTransferCount{0};
  SystemThreadInformation Threads[1]{};
};

inline constexpr std::uint32_t kSystemProcessInformation = 5;  // SYSTEM_INFORMATION_CLASS

// Layout guards for the snapshot parser (must match SYSTEM_PROCESS_INFORMATION).
// Threads offset: 256 on x64, 184 on x86. UniqueProcessId: 80 on x64, 68 on x86.
static_assert(
    offsetof(SystemProcessInformation, Threads) == (sizeof(void*) == 8 ? 256u : 184u),
    "SystemProcessInformation::Threads offset drift");
static_assert(
    offsetof(SystemProcessInformation, UniqueProcessId) == (sizeof(void*) == 8 ? 80u : 68u),
    "SystemProcessInformation::UniqueProcessId offset drift");

}  // namespace vein::nt
