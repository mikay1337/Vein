#include <vein/process/process.hpp>

#include <type_traits>

namespace vein
{

namespace
{
  using IsWow64Process2Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
}  // namespace

auto process_arch(HANDLE handle) -> Arch
{
  if (handle == nullptr)
    return Arch::Unknown;

  if (auto* fn = reinterpret_cast<IsWow64Process2Fn>(
          reinterpret_cast<void*>(::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"))))
  {
    USHORT process_machine = 0;
    USHORT native_machine = 0;
    if (fn(handle, &process_machine, &native_machine))
    {
      constexpr USHORT kImageFileMachineUnknown = 0;
      constexpr USHORT kImageFileMachineI386 = 0x014c;
      constexpr USHORT kImageFileMachineAmd64 = 0x8664;
      if (process_machine == kImageFileMachineUnknown)
        process_machine = native_machine;
      if (process_machine == kImageFileMachineI386)
        return Arch::X86;
      if (process_machine == kImageFileMachineAmd64)
        return Arch::X64;
      return Arch::Unknown;
    }
  }

  BOOL is_wow64 = FALSE;
  if (!::IsWow64Process(handle, &is_wow64))
    return Arch::Unknown;
  if (is_wow64)
    return Arch::X86;
#if defined(_M_X64)
  return Arch::X64;
#elif defined(_M_IX86)
  return Arch::X86;
#else
  // Native host architecture fallback.
  return sizeof(void*) == sizeof(std::uint64_t) ? Arch::X64 : Arch::X86;
#endif
}

auto Process::open(std::uint32_t pid, std::uint32_t access) -> Result<Process>
{
  if (pid == 0)
    return Result<Process>::err(ErrorCode::InvalidArgument, "pid must be non-zero");

  if (access == 0)
  {
    access = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
             PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_SUSPEND_RESUME;
  }

  HANDLE handle = ::OpenProcess(access, FALSE, pid);
  if (handle == nullptr)
  {
    const std::uint32_t win32 = ::GetLastError();
    const ErrorCode code = win32 == ERROR_ACCESS_DENIED ? ErrorCode::AccessDenied : ErrorCode::ProcessNotFound;
    return Result<Process>::err(Error{code, "OpenProcess failed", static_cast<std::int32_t>(win32), win32});
  }

  Process process;
  process.handle_ = make_unique_handle(handle);
  process.pid_ = pid;
  process.arch_ = process_arch(handle);
  return Result<Process>::ok(std::move(process));
}

}  // namespace vein
