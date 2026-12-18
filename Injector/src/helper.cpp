//#include <injector/core/helper.hpp>
//
//#include <Windows.h>
//
//#include <InsomniaCore/external/lazy_importer/lazy_importer.hpp>
//
//
//namespace Insomnia::injector::helper
//{
//
//    void* get_ntdll()
//    {
//        static auto ntdll_module = LI_MODULE("ntdll.dll").get();
//        return ntdll_module;
//    }
//
//
//    void* virtual_alloc_ex(HANDLE hProcess,  LPVOID lpAddress,  SIZE_T dwSize,uint32_t flAllocationType,  uint32_t flProtect)
//    {
//        static auto NtAllocateVirtualMemoryPtr = LI_FN(NtAllocateVirtualMemory).in(get_ntdll());
//         void* buffer = lpAddress;
//        SIZE_T size = dwSize;
//
//        return NT_SUCCESS(
//                   NtAllocateVirtualMemoryPtr(hProcess, &buffer, 0, &size, flAllocationType, flProtect))
//                   ? buffer : nullptr;
//    }
//
//    bool virtual_free_ex(HANDLE hProcess,LPVOID lpAddress, SIZE_T dwSize, uint32_t dwFreeType)
//    {
//        static auto NtFreeVirtualMemoryPtr = LI_FN(NtFreeVirtualMemory).in(get_ntdll());
//        PVOID addr = lpAddress;
//        SIZE_T size = dwSize;
//        return NT_SUCCESS(NtFreeVirtualMemoryPtr(hProcess, &addr, &size, dwFreeType));
//    }
//
//    
//    bool virtual_protect_ex(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, uint32_t flNewProtect,
//        PDWORD lpflOldProtect)
//    {
//        static auto NtProtectVirtualMemoryPtr = LI_FN(NtProtectVirtualMemory).in(get_ntdll());
//
//        
//        ULONG oldProtect = 0;
//        PVOID addr = lpAddress;
//        SIZE_T size = dwSize;
//        auto result = NT_SUCCESS(NtProtectVirtualMemoryPtr(hProcess, &addr, &size, PAGE_EXECUTE_READ, &oldProtect));
//        if (lpflOldProtect)
//            *lpflOldProtect = oldProtect;
//    
//        return result;
//    }
//
//    bool write_process_memory(HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer, SIZE_T nSize,
//                              SIZE_T* lpNumberOfBytesWritten)
//    {
//        static auto NtWriteVirtualMemoryPtr = LI_FN(NtWriteVirtualMemory).in(get_ntdll());
//
//        SIZE_T written = 0;
//        auto result = NT_SUCCESS(NtWriteVirtualMemoryPtr(hProcess, lpBaseAddress, const_cast<PVOID>(lpBuffer),
//                                                   nSize, &written));
//        if (lpNumberOfBytesWritten)
//            *lpNumberOfBytesWritten = written;
//        return result;
//    }
//
//    bool read_process_memory(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize,
//                             SIZE_T* lpNumberOfBytesRead)
//    {
//        static auto NtReadVirtualMemoryPtr = LI_FN(NtReadVirtualMemory).in(get_ntdll());
//
//        SIZE_T read = 0;
//        auto result = NT_SUCCESS(
//            NtReadVirtualMemoryPtr(hProcess, const_cast<PVOID>(lpBaseAddress), lpBuffer, nSize, &read));
//        if (lpNumberOfBytesRead)
//            *lpNumberOfBytesRead = read;
//        return result;
//    }
//
//}  // namespace Insomnia::injector::helper