#include <vein/nt/ntdll.hpp>

namespace vein::nt
{

namespace
{
template <class T>
auto resolve(HMODULE module, const char* name) -> T
{
  return reinterpret_cast<T>(::GetProcAddress(module, name));
}
}  // namespace

auto get_ntdll() -> const Ntdll&
{
  static const Ntdll instance = [] {
    Ntdll ntdll{};
    ntdll.module = ::GetModuleHandleW(L"ntdll.dll");
    if (ntdll.module != nullptr)
    {
      ntdll.query_system_information =
          resolve<Ntdll::NtQuerySystemInformationFn>(ntdll.module, "NtQuerySystemInformation");
      ntdll.read_virtual_memory = resolve<Ntdll::NtReadVirtualMemoryFn>(ntdll.module, "NtReadVirtualMemory");
      ntdll.write_virtual_memory = resolve<Ntdll::NtWriteVirtualMemoryFn>(ntdll.module, "NtWriteVirtualMemory");
      ntdll.allocate_virtual_memory =
          resolve<Ntdll::NtAllocateVirtualMemoryFn>(ntdll.module, "NtAllocateVirtualMemory");
      ntdll.protect_virtual_memory = resolve<Ntdll::NtProtectVirtualMemoryFn>(ntdll.module, "NtProtectVirtualMemory");
      ntdll.free_virtual_memory = resolve<Ntdll::NtFreeVirtualMemoryFn>(ntdll.module, "NtFreeVirtualMemory");
      ntdll.create_thread_ex = resolve<Ntdll::NtCreateThreadExFn>(ntdll.module, "NtCreateThreadEx");
      ntdll.open_process = resolve<Ntdll::NtOpenProcessFn>(ntdll.module, "NtOpenProcess");
      ntdll.create_section = resolve<Ntdll::NtCreateSectionFn>(ntdll.module, "NtCreateSection");
      ntdll.map_view_of_section = resolve<Ntdll::NtMapViewOfSectionFn>(ntdll.module, "NtMapViewOfSection");
      ntdll.unmap_view_of_section = resolve<Ntdll::NtUnmapViewOfSectionFn>(ntdll.module, "NtUnmapViewOfSection");
      ntdll.query_information_process =
          resolve<Ntdll::NtQueryInformationProcessFn>(ntdll.module, "NtQueryInformationProcess");
    }
    return ntdll;
  }();
  return instance;
}

}  // namespace vein::nt
