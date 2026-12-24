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
  // All NT entry points use stdcall (__stdcall): on x86 the callee cleans the
  // stack by the parameter byte count, so the typedefs must carry __stdcall
  // (and host-sized ULONG_PTR) or x86 hosts fast-fail on the return mismatch.
  using NtQuerySystemInformationFn = NtStatus(__stdcall*)(ULONG, void*, ULONG, ULONG*);
  using NtReadVirtualMemoryFn = NtStatus(__stdcall*)(HANDLE, const void*, void*, SIZE_T, SIZE_T*);
  using NtWriteVirtualMemoryFn = NtStatus(__stdcall*)(HANDLE, void*, const void*, SIZE_T, SIZE_T*);
  using NtAllocateVirtualMemoryFn =
      NtStatus(__stdcall*)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
  using NtProtectVirtualMemoryFn =
      NtStatus(__stdcall*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
  using NtFreeVirtualMemoryFn = NtStatus(__stdcall*)(HANDLE, PVOID*, PSIZE_T, ULONG);
  using NtCreateThreadExFn = NtStatus(__stdcall*)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG,
                                                  SIZE_T, SIZE_T, SIZE_T, PVOID);
  using NtOpenProcessFn = NtStatus(__stdcall*)(PHANDLE, ACCESS_MASK, void*);  // POBJECT_ATTRIBUTES*
  using NtCreateSectionFn = NtStatus(__stdcall*)(PHANDLE, ACCESS_MASK, void*, PLARGE_INTEGER, ULONG, ULONG,
                                                 HANDLE);
  using NtMapViewOfSectionFn = NtStatus(__stdcall*)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER,
                                                   PSIZE_T, ULONG, ULONG, ULONG);
  using NtUnmapViewOfSectionFn = NtStatus(__stdcall*)(HANDLE, PVOID);
  using NtQueryInformationProcessFn = NtStatus(__stdcall*)(HANDLE, ULONG, void*, ULONG, ULONG*);

  HMODULE module{nullptr};

  NtQuerySystemInformationFn query_system_information{nullptr};
  NtReadVirtualMemoryFn read_virtual_memory{nullptr};
  NtWriteVirtualMemoryFn write_virtual_memory{nullptr};
  NtAllocateVirtualMemoryFn allocate_virtual_memory{nullptr};
  NtProtectVirtualMemoryFn protect_virtual_memory{nullptr};
  NtFreeVirtualMemoryFn free_virtual_memory{nullptr};
  NtCreateThreadExFn create_thread_ex{nullptr};
  NtOpenProcessFn open_process{nullptr};
  NtCreateSectionFn create_section{nullptr};
  NtMapViewOfSectionFn map_view_of_section{nullptr};
  NtUnmapViewOfSectionFn unmap_view_of_section{nullptr};
  NtQueryInformationProcessFn query_information_process{nullptr};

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
