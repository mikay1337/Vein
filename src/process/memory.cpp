#include <vein/process/memory.hpp>

#include <vein/nt/ntdll.hpp>

namespace vein
{

auto RemoteMemory::read(std::uintptr_t address, void* buffer, std::size_t size) const -> Result<void>
{
  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.read_virtual_memory == nullptr)
    return Result<void>::err(ErrorCode::InternalError, "NtReadVirtualMemory unavailable");

  std::size_t bytes = 0;
  const nt::NtStatus status =
      ntdll.read_virtual_memory(process_, reinterpret_cast<const void*>(address), buffer, size, &bytes);
  if (!nt::nt_success(status))
    return Result<void>::err(nt::make_nt_error("NtReadVirtualMemory failed", status));
  return Result<void>::ok();
}

auto RemoteMemory::write(std::uintptr_t address, const void* buffer, std::size_t size) const -> Result<void>
{
  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.write_virtual_memory == nullptr)
    return Result<void>::err(ErrorCode::InternalError, "NtWriteVirtualMemory unavailable");

  std::size_t bytes = 0;
  const nt::NtStatus status = ntdll.write_virtual_memory(
      process_, reinterpret_cast<void*>(address), buffer, size, &bytes);
  if (!nt::nt_success(status))
    return Result<void>::err(nt::make_nt_error("NtWriteVirtualMemory failed", status));
  return Result<void>::ok();
}

auto RemoteMemory::allocate(std::uintptr_t preferred_base, std::size_t size, std::uint32_t protect) const
    -> Result<std::uintptr_t>
{
  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.allocate_virtual_memory == nullptr)
    return Result<std::uintptr_t>::err(ErrorCode::InternalError, "NtAllocateVirtualMemory unavailable");

  void* base = reinterpret_cast<void*>(preferred_base);
  std::size_t region = size;
  const nt::NtStatus status = ntdll.allocate_virtual_memory(process_, &base, 0, &region,
                                                            MEM_RESERVE | MEM_COMMIT, protect);
  if (!nt::nt_success(status))
    return Result<std::uintptr_t>::err(nt::make_nt_error("NtAllocateVirtualMemory failed", status));
  return Result<std::uintptr_t>::ok(reinterpret_cast<std::uintptr_t>(base));
}

auto RemoteMemory::protect(std::uintptr_t address, std::size_t size, std::uint32_t new_protect) const
    -> Result<std::uint32_t>
{
  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.protect_virtual_memory == nullptr)
    return Result<std::uint32_t>::err(ErrorCode::InternalError, "NtProtectVirtualMemory unavailable");

  void* base = reinterpret_cast<void*>(address);
  std::size_t region = size;
  std::uint32_t old_protect = 0;
  const nt::NtStatus status = ntdll.protect_virtual_memory(process_, &base, &region, new_protect, &old_protect);
  if (!nt::nt_success(status))
    return Result<std::uint32_t>::err(nt::make_nt_error("NtProtectVirtualMemory failed", status));
  return Result<std::uint32_t>::ok(old_protect);
}

auto RemoteMemory::free(std::uintptr_t address) const -> Result<void>
{
  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.free_virtual_memory == nullptr)
    return Result<void>::err(ErrorCode::InternalError, "NtFreeVirtualMemory unavailable");

  void* base = reinterpret_cast<void*>(address);
  std::size_t region = 0;
  const nt::NtStatus status = ntdll.free_virtual_memory(process_, &base, &region, MEM_RELEASE);
  if (!nt::nt_success(status))
    return Result<void>::err(nt::make_nt_error("NtFreeVirtualMemory failed", status));
  return Result<void>::ok();
}

}  // namespace vein
