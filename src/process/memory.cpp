#include <vein/process/memory.hpp>

#include <vein/nt/ntdll.hpp>

namespace vein
{

RemoteMemory::RemoteMemory(const Process& process) noexcept : process_(process.handle()), target_arch_(process.arch())
{
}

auto RemoteMemory::handle() const noexcept -> HANDLE
{
  return process_;
}

auto RemoteMemory::target_arch() const noexcept -> Arch
{
  return target_arch_;
}

auto RemoteMemory::fits_target_pointer(std::uintptr_t address) const noexcept -> bool
{
  if (target_arch_ == Arch::X86)
    return address <= 0xFFFFFFFFull;
  return true;
}

auto RemoteMemory::fits_low_range(std::uintptr_t address) const noexcept -> bool
{
  // On a 32-bit host every uintptr_t is < 4 GiB by construction; the constant
  // is widened to uint64_t to avoid truncation warnings there.
  constexpr std::uint64_t kLowLimit = 0x100000000ull;  // 4 GiB
  return static_cast<std::uint64_t>(address) < kLowLimit;
}

auto RemoteMemory::requires_low_addresses() const noexcept -> bool
{
  if (target_arch_ == Arch::X86)
    return true;
  // 32-bit host cannot address remote regions at/above 4 GiB in x64 targets.
  return sizeof(void*) == sizeof(std::uint32_t);
}

auto RemoteMemory::read(std::uintptr_t address, void* buffer, std::size_t size) const -> Result<void>
{
  if (!fits_target_pointer(address))
    return Result<void>::err(ErrorCode::RemoteAddressOutOfRange, "remote address exceeds target pointer width");
  if (buffer == nullptr && size != 0)
    return Result<void>::err(ErrorCode::InvalidArgument, "null buffer for remote read");

  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.read_virtual_memory == nullptr)
    return Result<void>::err(ErrorCode::InternalError, "NtReadVirtualMemory unavailable");

  SIZE_T bytes = 0;
  const nt::NtStatus status =
      ntdll.read_virtual_memory(process_, reinterpret_cast<const void*>(address), buffer, size, &bytes);
  if (!nt::nt_success(status))
    return Result<void>::err(nt::make_nt_error("NtReadVirtualMemory failed", status));
  return Result<void>::ok();
}

auto RemoteMemory::write(std::uintptr_t address, const void* buffer, std::size_t size) const -> Result<void>
{
  if (!fits_target_pointer(address))
    return Result<void>::err(ErrorCode::RemoteAddressOutOfRange, "remote address exceeds target pointer width");
  if (buffer == nullptr && size != 0)
    return Result<void>::err(ErrorCode::InvalidArgument, "null buffer for remote write");

  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.write_virtual_memory == nullptr)
    return Result<void>::err(ErrorCode::InternalError, "NtWriteVirtualMemory unavailable");

  SIZE_T bytes = 0;
  const nt::NtStatus status =
      ntdll.write_virtual_memory(process_, reinterpret_cast<void*>(address), buffer, size, &bytes);
  if (!nt::nt_success(status))
    return Result<void>::err(nt::make_nt_error("NtWriteVirtualMemory failed", status));
  return Result<void>::ok();
}

auto RemoteMemory::allocate(std::uintptr_t preferred_base, std::size_t size, std::uint32_t protect) const
    -> Result<std::uintptr_t>
{
  if (size == 0)
    return Result<std::uintptr_t>::err(ErrorCode::InvalidArgument, "cannot allocate zero bytes");
  if (preferred_base != 0 && !fits_target_pointer(preferred_base))
    return Result<std::uintptr_t>::err(ErrorCode::RemoteAddressOutOfRange,
                                       "preferred base exceeds target pointer width");
  if (requires_low_addresses() && preferred_base != 0 && !fits_low_range(preferred_base))
    return Result<std::uintptr_t>::err(ErrorCode::RemoteAddressOutOfRange,
                                       "preferred base is outside the low (<4 GiB) range");

  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.allocate_virtual_memory == nullptr)
    return Result<std::uintptr_t>::err(ErrorCode::InternalError, "NtAllocateVirtualMemory unavailable");

  void* base = reinterpret_cast<void*>(preferred_base);
  SIZE_T region = size;
  const nt::NtStatus status =
      ntdll.allocate_virtual_memory(process_, &base, 0, &region, MEM_RESERVE | MEM_COMMIT, protect);
  if (!nt::nt_success(status))
    return Result<std::uintptr_t>::err(nt::make_nt_error("NtAllocateVirtualMemory failed", status));
  const auto allocated = reinterpret_cast<std::uintptr_t>(base);
  if (requires_low_addresses() && !fits_low_range(allocated))
  {
    // Roll back rather than hand out an address the host cannot reference.
    void* rollback = base;
    SIZE_T zero = 0;
    (void)ntdll.free_virtual_memory(process_, &rollback, &zero, MEM_RELEASE);
    return Result<std::uintptr_t>::err(ErrorCode::RemoteAddressOutOfRange,
                                       "allocation landed outside the low (<4 GiB) range");
  }
  return Result<std::uintptr_t>::ok(allocated);
}

auto RemoteMemory::allocate_low(std::size_t size, std::uint32_t protect) const -> Result<std::uintptr_t>
{
  // Scan upward from a low base; NtAllocateVirtualMemory with a preferred
  // low address either honours it or picks the next free region, which we
  // then validate. A handful of probes covers typical fragmentation.
  constexpr std::uintptr_t kStart = 0x10000ull;
  constexpr int kAttempts = 32;
  for (int i = 0; i < kAttempts; ++i)
  {
    const std::uintptr_t candidate = kStart + static_cast<std::uintptr_t>(i) * 0x100000ull;
    auto result = allocate(candidate, size, protect);
    if (result)
      return result;
    if (result.error().code != ErrorCode::RemoteError)
      return result;
  }
  return allocate(0, size, protect);
}

auto RemoteMemory::protect(std::uintptr_t address, std::size_t size, std::uint32_t new_protect) const
    -> Result<std::uint32_t>
{
  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.protect_virtual_memory == nullptr)
    return Result<std::uint32_t>::err(ErrorCode::InternalError, "NtProtectVirtualMemory unavailable");

  void* base = reinterpret_cast<void*>(address);
  SIZE_T region = size;
  ULONG old_protect = 0;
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
  SIZE_T region = 0;
  const nt::NtStatus status = ntdll.free_virtual_memory(process_, &base, &region, MEM_RELEASE);
  if (!nt::nt_success(status))
    return Result<void>::err(nt::make_nt_error("NtFreeVirtualMemory failed", status));
  return Result<void>::ok();
}

auto RemoteMemory::map_view(HANDLE section, std::size_t expected_size, std::uint32_t protect) const
    -> Result<std::uintptr_t>
{
  if (section == nullptr || section == INVALID_HANDLE_VALUE)
    return Result<std::uintptr_t>::err(ErrorCode::InvalidArgument, "invalid section handle");

  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.map_view_of_section == nullptr)
    return Result<std::uintptr_t>::err(ErrorCode::InternalError, "NtMapViewOfSection unavailable");

  // For image sections ViewSize must be 0 (kernel maps the whole image) or
  // exactly SizeOfImage; pass 0 and validate the returned size.
  void* base = nullptr;
  SIZE_T view_size = 0;
  constexpr ULONG kViewShare = 1;  // SECTION_INHERIT::ViewShare
  const nt::NtStatus status =
      ntdll.map_view_of_section(section, process_, &base, 0, 0, nullptr, &view_size, kViewShare, 0, protect);
  if (!nt::nt_success(status))
    return Result<std::uintptr_t>::err(nt::make_nt_error("NtMapViewOfSection failed", status));

  const auto mapped = reinterpret_cast<std::uintptr_t>(base);
  auto rollback = [&]() {
    if (ntdll.unmap_view_of_section != nullptr)
      (void)ntdll.unmap_view_of_section(process_, base);
  };
  if (view_size < expected_size)
  {
    rollback();
    return Result<std::uintptr_t>::err(ErrorCode::RemoteError,
                                       "NtMapViewOfSection returned a view smaller than SizeOfImage");
  }
  if (!fits_target_pointer(mapped) || (requires_low_addresses() && !fits_low_range(mapped)))
  {
    rollback();
    return Result<std::uintptr_t>::err(ErrorCode::RemoteAddressOutOfRange,
                                       "mapped view base is outside the addressable target range");
  }
  return Result<std::uintptr_t>::ok(mapped);
}

auto RemoteMemory::unmap_view(std::uintptr_t base) const -> Result<void>
{
  if (base == 0)
    return Result<void>::err(ErrorCode::InvalidArgument, "cannot unmap a null view");
  const auto& ntdll = nt::get_ntdll();
  if (!ntdll.valid() || ntdll.unmap_view_of_section == nullptr)
    return Result<void>::err(ErrorCode::InternalError, "NtUnmapViewOfSection unavailable");
  const nt::NtStatus status = ntdll.unmap_view_of_section(process_, reinterpret_cast<void*>(base));
  if (!nt::nt_success(status))
    return Result<void>::err(nt::make_nt_error("NtUnmapViewOfSection failed", status));
  return Result<void>::ok();
}

}  // namespace vein
