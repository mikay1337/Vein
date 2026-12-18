#pragma once

#include <Windows.h>

#include <cstddef>
#include <cstdint>

#include "vein/core/result.hpp"
#include "vein/nt/structs.hpp"

namespace vein::nt
{

struct Ntdll
{
  using NtQuerySystemInformationFn = NtStatus (*)(std::uint32_t, void*, std::uint32_t, std::uint32_t*);
  using NtReadVirtualMemoryFn = NtStatus (*)(HANDLE, const void*, void*, std::size_t, std::size_t*);
  using NtWriteVirtualMemoryFn = NtStatus (*)(HANDLE, void*, const void*, std::size_t, std::size_t*);
  using NtAllocateVirtualMemoryFn = NtStatus (*)(HANDLE, void**, std::uintptr_t, std::size_t*, std::uint32_t, std::uint32_t);
  using NtProtectVirtualMemoryFn = NtStatus (*)(HANDLE, void**, std::size_t*, std::uint32_t, std::uint32_t*);
  using NtFreeVirtualMemoryFn = NtStatus (*)(HANDLE, void**, std::size_t*, std::uint32_t);
  using NtCreateThreadExFn = NtStatus (*)(HANDLE*, DWORD, void*, HANDLE, void*, void*, DWORD, std::size_t,
                                          std::size_t, std::size_t, void*);
  using NtOpenProcessFn = NtStatus (*)(HANDLE*, DWORD, void*);

  HMODULE module{nullptr};

  NtQuerySystemInformationFn query_system_information{nullptr};
  NtReadVirtualMemoryFn read_virtual_memory{nullptr};
  NtWriteVirtualMemoryFn write_virtual_memory{nullptr};
  NtAllocateVirtualMemoryFn allocate_virtual_memory{nullptr};
  NtProtectVirtualMemoryFn protect_virtual_memory{nullptr};
  NtFreeVirtualMemoryFn free_virtual_memory{nullptr};
  NtCreateThreadExFn create_thread_ex{nullptr};
  NtOpenProcessFn open_process{nullptr};

  bool valid() const noexcept { return module != nullptr; }
};

// Dynamically resolves ntdll functions (cached process-wide).
auto get_ntdll() -> const Ntdll&;

inline auto nt_success(NtStatus status) noexcept -> bool { return status >= 0; }

inline auto make_nt_error(std::string message, NtStatus status) -> Error
{
  return Error{ErrorCode::RemoteError, std::move(message), status, 0};
}

}  // namespace vein::nt
