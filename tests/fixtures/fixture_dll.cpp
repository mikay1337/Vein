// M4 integration fixture (linked into vein_manual_map_test when any host
// arch is selected; the matching-arch copy is also built as
// vein_fixture_<arch>.dll by the cross-arch subdirectory below).
//
// Exercises: relocations (data pointer), normal imports, a TLS callback,
// a __declspec(thread) variable, named data exports, DllMain that tags a
// data export, and /GS security cookie (default /GS- off; build adds /GS).

#include <Windows.h>

#include <cstdint>
#include <string>

namespace
{

volatile std::uint32_t g_magic_marker = 0x4D414749;  // 'MAGI' - reloc-free data
volatile std::uint32_t g_dllmain_tag = 0;
volatile std::uint32_t g_tls_cb_ran = 0;
volatile std::uint64_t g_self_addr = 0;
volatile std::uintptr_t g_dllmain_reserved = 0;

__declspec(thread) std::uint32_t g_thread_local_slot = 0xABCDEF01u;

// C1 (P0-2): zero-initialised TLS slot. MSVC keeps the zero-initialised part
// of the template in the image (SizeOfZeroFill == 0), so the module test
// rewrites the *mapped* TLS directory to move the whole template into
// SizeOfZeroFill. Reading this slot then proves the manual path zero-fills the
// tail of the block instead of exposing heap garbage.
__declspec(thread) std::uint32_t g_tls_zero_slot;

void NTAPI tls_callback(PVOID dll, DWORD reason, PVOID reserved)
{
  (void)dll;
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH)
  {
    g_tls_cb_ran = 1;
    g_thread_local_slot = 0x11223344u;
  }
}

}  // namespace

#if defined(_M_X64)
#pragma section(".CRT$XLB", read)
__declspec(allocate(".CRT$XLB")) PIMAGE_TLS_CALLBACK g_tls_callbacks[] = {tls_callback, nullptr};
#elif defined(_M_IX86)
#pragma section(".CRT$XLB", read)
__declspec(allocate(".CRT$XLB")) PIMAGE_TLS_CALLBACK g_tls_callbacks[] = {tls_callback, nullptr};
#endif

extern "C" __declspec(dllexport) std::uint32_t __stdcall magic_value()
{
  return g_magic_marker;
}

extern "C" __declspec(dllexport) std::uint32_t __stdcall dllmain_tag_value()
{
  return g_dllmain_tag;
}

extern "C" __declspec(dllexport) std::uint32_t __stdcall tls_cb_ran_value()
{
  return g_tls_cb_ran;
}

extern "C" __declspec(dllexport) std::uint32_t __stdcall thread_local_value()
{
  return g_thread_local_slot;
}

// C1 (P0-2): the zero-initialised slot; the module test turns the whole TLS
// template into SizeOfZeroFill, so a non-zero read proves heap garbage leaked
// into the manual TLS block.
extern "C" __declspec(dllexport) std::uint32_t __stdcall tls_zero_value()
{
  return g_tls_zero_slot;
}

extern "C" __declspec(dllexport) std::uint64_t __stdcall self_addr_value()
{
  return g_self_addr;
}

// M10: lpReserved value the target received in DllMain(DLL_PROCESS_ATTACH).
extern "C" __declspec(dllexport) std::uintptr_t __stdcall dllmain_reserved_value()
{
  return g_dllmain_reserved;
}

// Function-local `static std::string`: one process-wide instance with dynamic
// initialization (.CRT$XCU / thread-safe guard) inside the mapped image.
extern "C" __declspec(dllexport) const char* __stdcall static_string_inside_fn()
{
  static std::string value = "static-inside-fn";
  return value.c_str();
}

// Function-local `thread_local std::string`: one instance per thread with
// dynamic TLS initialization. Only a thread created after the injection gets
// the loader TLS block, so the test calls this from a fresh thread only.
extern "C" __declspec(dllexport) const char* __stdcall thread_local_string_inside_fn()
{
  thread_local std::string value = "tls-inside-fn";
  return value.c_str();
}

// M9 SEH probe: raises a private software exception and returns a tag from
// the __except block. x64 needs the mapped image's RUNTIME_FUNCTION table
// (RtlAddFunctionTable); x86 exercises frame-based SEH / SafeSEH dispatch.
extern "C" __declspec(dllexport) std::uint32_t __stdcall seh_probe_value()
{
  __try
  {
    ::RaiseException(0x43210001u, 0, 0, nullptr);
    return 0u;
  }
  __except (::GetExceptionCode() == 0x43210001u ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
  {
    return 0x5E4A5E4Au;
  }
}

// Same probe with one (ignored) argument. Needed when the mapped image is
// invoked from a remote target thread via BasicExecution, whose routine
// contract is `Ptr routine(Ptr)` and relies on the callee cleaning the
// argument on x86 (stdcall ret 4). A zero-argument stdcall would return
// with `ret 0` and unbalance the stub stack.
extern "C" __declspec(dllexport) std::uint32_t __stdcall seh_probe_remote(std::uint32_t)
{
  __try
  {
    ::RaiseException(0x43210001u, 0, 0, nullptr);
    return 0u;
  }
  __except (::GetExceptionCode() == 0x43210001u ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
  {
    return 0x5E4A5E4Au;
  }
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
  if (reason == DLL_PROCESS_ATTACH)
  {
    g_self_addr = reinterpret_cast<std::uint64_t>(instance);
    g_dllmain_reserved = reinterpret_cast<std::uintptr_t>(reserved);
    g_dllmain_tag = 0xD11A11u;
    MessageBoxA(nullptr, "DLL_PROCESS_ATTACH", "Test", 0);
  }
  else if (reason == DLL_PROCESS_DETACH)
    MessageBoxA(nullptr, "DLL_PROCESS_DETACH", "Test", 0);
  else if (reason == DLL_THREAD_ATTACH)
    MessageBoxA(nullptr, "DLL_THREAD_ATTACH", "Test", 0);
  else if (reason == DLL_THREAD_DETACH)
    MessageBoxA(nullptr, "DLL_THREAD_DETACH", "Test", 0);
  return TRUE;
}
