#include <vein/process/snapshot.hpp>

#include <Windows.h>

#include <algorithm>
#include <span>
#include <cstring>
#include <cwctype>
#include <optional>
#include <vector>

#include "vein/nt/ntdll.hpp"
#include "vein/nt/structs.hpp"

namespace vein
{

namespace
{

// Field offsets inside SYSTEM_PROCESS_INFORMATION / SYSTEM_THREAD_INFORMATION
// depend on the pointer size of the *host* process (the structs are produced
// in the host's bitness by the kernel). We therefore parse by explicit offset
// table instead of relying on a single compiled struct layout.
struct Layout
{
  std::size_t number_of_threads{0};
  std::size_t image_name_length{0};
  std::size_t image_name_buffer{0};
  std::size_t unique_process_id{0};
  std::size_t inherited_from_pid{0};
  std::size_t thread_start_address{0};
  std::size_t thread_client_id_tid{0};
  std::size_t thread_base_priority{0};
  std::size_t thread_context_switches{0};
  std::size_t thread_state{0};
  std::size_t thread_wait_reason{0};
  std::size_t thread_wait_time{0};
  std::size_t header_size{0};  // offset of Threads[0]
  std::size_t thread_size{0};  // stride of one SYSTEM_THREAD_INFORMATION
};

auto make_layout() -> Layout
{
  Layout layout{};
  if constexpr (sizeof(void*) == sizeof(std::uint64_t))
  {
    // SYSTEM_PROCESS_INFORMATION (x64 offsets):
    // NextEntryOffset(0) NumberOfThreads(4) Reserved1[3](8)
    // CreateTime(32) UserTime(40) KernelTime(48) ImageName(56)
    // BasePriority(72) UniqueProcessId(80) InheritedFromUniqueProcessId(88)
    // ... Threads at 256 (8-byte aligned).
    layout.number_of_threads = 4;
    layout.image_name_length = 56;   // UNICODE_STRING.Length
    layout.image_name_buffer = 64;   // UNICODE_STRING.Buffer
    layout.unique_process_id = 80;
    layout.inherited_from_pid = 88;
    layout.header_size = 256;  // offsetof(..., Threads)

    // SYSTEM_THREAD_INFORMATION (x64): KernelTime(0) UserTime(8)
    // CreateTime(16) WaitTime(24) StartAddress(32) ClientId(40)
    // Priority(56) BasePriority(60) ContextSwitches(64) ThreadState(68)
    // WaitReason(72) -> size 80 (8-byte aligned)
    layout.thread_wait_time = 24;
    layout.thread_start_address = 32;
    layout.thread_client_id_tid = 48;  // ClientId (40) + UniqueProcess (8) = UniqueThread
    layout.thread_base_priority = 60;
    layout.thread_context_switches = 64;
    layout.thread_state = 68;
    layout.thread_wait_reason = 72;
    layout.thread_size = 80;
  }
  else
  {
    // SYSTEM_PROCESS_INFORMATION (x86 offsets):
    // NextEntryOffset(0) NumberOfThreads(4) Reserved1[3](8) (LARGE_INTEGER x3 = 24 bytes)
    // CreateTime(32) UserTime(40) KernelTime(48) ImageName(56)
    // BasePriority(64) UniqueProcessId(68) InheritedFromUniqueProcessId(72)
    // ... Threads at 184 (4-byte aligned).
    layout.number_of_threads = 4;
    layout.image_name_length = 56;
    layout.image_name_buffer = 60;
    layout.unique_process_id = 68;
    layout.inherited_from_pid = 72;
    layout.header_size = 184;

    // SYSTEM_THREAD_INFORMATION (x86): times are 8 bytes each (4-byte aligned),
    // WaitTime(24) StartAddress(28) ClientId(32) Priority(40) BasePriority(44)
    // ContextSwitches(48) ThreadState(52) WaitReason(56). The SDK struct is
    // 60 bytes, but the kernel pads each record to 8-byte alignment, so the
    // stride is 64 (verified empirically against live NtQuerySystemInformation
    // output: ClientId fields repeat every 64 bytes on x86).
    layout.thread_wait_time = 24;
    layout.thread_start_address = 28;
    layout.thread_client_id_tid = 36;  // ClientId (32) + UniqueProcess (4) = UniqueThread
    layout.thread_base_priority = 44;
    layout.thread_context_switches = 48;
    layout.thread_state = 52;
    layout.thread_wait_reason = 56;
    layout.thread_size = 64;
  }
  return layout;
}

auto read_u32(std::span<const std::uint8_t> buf, std::size_t offset) -> std::optional<std::uint32_t>
{
  if (offset > buf.size() || buf.size() - offset < sizeof(std::uint32_t))
    return std::nullopt;
  std::uint32_t value{};
  std::memcpy(&value, buf.data() + offset, sizeof(value));
  return value;
}

auto read_u16(std::span<const std::uint8_t> buf, std::size_t offset) -> std::optional<std::uint16_t>
{
  if (offset > buf.size() || buf.size() - offset < sizeof(std::uint16_t))
    return std::nullopt;
  std::uint16_t value{};
  std::memcpy(&value, buf.data() + offset, sizeof(value));
  return value;
}

template <class T>
auto read_ptr(std::span<const std::uint8_t> buf, std::size_t offset) -> std::optional<T>
{
  if (offset > buf.size() || buf.size() - offset < sizeof(T))
    return std::nullopt;
  T value{};
  std::memcpy(static_cast<void*>(&value), buf.data() + offset, sizeof(value));
  return value;
}

auto parse(std::span<const std::uint8_t> buf) -> Result<std::vector<ProcessSnapshotInfo>>
{
  const Layout layout = make_layout();
  std::vector<ProcessSnapshotInfo> entries;
  std::size_t offset = 0;

  while (true)
  {
    if (offset == 0 && !buf.empty())
    {
      // noop (first entry)
    }
    if (offset > buf.size() || buf.size() - offset < layout.header_size)
    {
      if (entries.empty())
        return Result<std::vector<ProcessSnapshotInfo>>::err(ErrorCode::RemoteError,
                                                            "snapshot buffer truncated");
      break;
    }

    const std::span<const std::uint8_t> entry = buf.subspan(offset);
    const auto next = read_u32(entry, 0).value_or(0);
    const auto thread_count = read_u32(entry, layout.number_of_threads).value_or(0);

    ProcessSnapshotInfo info{};
    info.pid = static_cast<std::uint32_t>(
        read_ptr<std::uintptr_t>(entry, layout.unique_process_id).value_or(0));
    info.parent_pid = static_cast<std::uint32_t>(
        read_ptr<std::uintptr_t>(entry, layout.inherited_from_pid).value_or(0));

    // Image name: UNICODE_STRING (Length in bytes, Buffer wchar_t*).
    if (const auto len = read_u16(entry, layout.image_name_length); len && *len > 0)
    {
      const auto buffer = read_ptr<wchar_t*>(entry, layout.image_name_buffer).value_or(nullptr);
      const std::size_t char_count = *len / sizeof(wchar_t);
      // The buffer points into this same allocation for the *host* structs.
      // Guard with a plausible range check on the live buffer.
      if (buffer != nullptr)
      {
        const auto begin = reinterpret_cast<const std::uint8_t*>(buffer);
        const auto base = buf.data();
        if (begin >= base && begin < base + buf.size() &&
            static_cast<std::size_t>(begin - base) + static_cast<std::size_t>(*len) <= buf.size())
        {
          info.image_name.assign(buffer, buffer + char_count);
        }
      }
    }

    const std::size_t available_threads =
        entry.size() > layout.header_size ? (entry.size() - layout.header_size) / layout.thread_size : 0;
    const std::size_t wanted = std::min<std::size_t>(thread_count, available_threads);
    info.threads.reserve(wanted);
    for (std::size_t i = 0; i < wanted; ++i)
    {
      const std::size_t tbase = layout.header_size + i * layout.thread_size;
      ThreadSnapshotInfo thread{};
      thread.tid = static_cast<std::uint32_t>(
          read_ptr<std::uintptr_t>(entry, tbase + layout.thread_client_id_tid).value_or(0));
      thread.start_address = read_ptr<std::uintptr_t>(entry, tbase + layout.thread_start_address).value_or(0);
      thread.base_priority =
          static_cast<std::int32_t>(read_u32(entry, tbase + layout.thread_base_priority).value_or(0));
      thread.thread_state = read_u32(entry, tbase + layout.thread_state).value_or(0);
      thread.wait_reason = read_u32(entry, tbase + layout.thread_wait_reason).value_or(0);
      thread.wait_time = read_u32(entry, tbase + layout.thread_wait_time).value_or(0);
      info.threads.push_back(thread);
    }

    entries.push_back(std::move(info));

    if (next == 0)
      break;
    if (next > buf.size() - offset)
      return Result<std::vector<ProcessSnapshotInfo>>::err(ErrorCode::RemoteError,
                                                          "snapshot NextEntryOffset out of range");
    offset += next;
  }

  return Result<std::vector<ProcessSnapshotInfo>>::ok(std::move(entries));
}

auto equal_case_insensitive(std::wstring_view a, std::wstring_view b) -> bool
{
  if (a.size() != b.size())
    return false;
  for (std::size_t i = 0; i < a.size(); ++i)
  {
    const wchar_t ca = static_cast<wchar_t>(std::towlower(a[i]));
    const wchar_t cb = static_cast<wchar_t>(std::towlower(b[i]));
    if (ca != cb)
      return false;
  }
  return true;
}

}  // namespace

auto ProcessesSnapshot::capture() -> Result<ProcessesSnapshot>
{
  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.query_system_information == nullptr)
    return Result<ProcessesSnapshot>::err(ErrorCode::InternalError,
                                          "NtQuerySystemInformation unavailable");

  std::vector<std::uint8_t> buffer(64 * 1024, 0);
  ULONG returned = 0;

  for (int attempt = 0; attempt < 8; ++attempt)
  {
    returned = 0;
    const nt::NtStatus status = ntdll.query_system_information(nt::kSystemProcessInformation, buffer.data(),
                                                               static_cast<std::uint32_t>(buffer.size()), &returned);
    if (nt::nt_success(status))
    {
      const std::size_t used = returned != 0 ? std::min<std::size_t>(returned, buffer.size()) : buffer.size();
      buffer.resize(used);
      auto parsed = parse(buffer);
      if (!parsed)
        return Result<ProcessesSnapshot>::err(parsed.error());
      ProcessesSnapshot snapshot;
      snapshot.entries_ = std::move(parsed.value());
      return Result<ProcessesSnapshot>::ok(std::move(snapshot));
    }

    if (status != nt::kStatusInfoLengthMismatch)
      return Result<ProcessesSnapshot>::err(nt::make_nt_error("NtQuerySystemInformation failed", status));

    const std::size_t needed = returned != 0 ? returned : buffer.size() * 2;
    if (needed <= buffer.size())
      buffer.resize(buffer.size() * 2 + 4096);
    else
      buffer.resize(needed + 4096);
  }

  return Result<ProcessesSnapshot>::err(ErrorCode::RemoteError, "snapshot still too large after retries");
}

auto ProcessesSnapshot::find_process(std::uint32_t pid) const noexcept -> const ProcessSnapshotInfo*
{
  for (const auto& entry : entries_)
  {
    if (entry.pid == pid)
      return &entry;
  }
  return nullptr;
}

auto ProcessesSnapshot::find_process_by_name(std::wstring_view name) const noexcept -> const ProcessSnapshotInfo*
{
  for (const auto& entry : entries_)
  {
    if (equal_case_insensitive(entry.image_name, name))
      return &entry;
  }
  return nullptr;
}

}  // namespace vein
