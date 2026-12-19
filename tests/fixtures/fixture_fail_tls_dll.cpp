// M9.6 fixture whose DllMain returns FALSE but which DOES declare TLS.
//
// This exercises the ordering that matters for loader-owned TLS: when the
// exact-build gate matches, the stub adopts loader-owned TLS before DllMain,
// then DllMain returns FALSE. Rollback is deferred (docs/M9-FUTURE-TASKS.md),
// so the host must report an explicit error that says the image/entry were
// intentionally left resident, and must not crash the target or leak the
// loader lock.

#include <Windows.h>
#include <cstdint>

namespace
{
volatile std::uint32_t g_tls_cb_ran_fail = 0;
__declspec(thread) std::uint32_t g_thread_local_fail = 0x0BADF00Du;
void NTAPI tls_callback(PVOID dll, DWORD reason, PVOID reserved)
{
  (void)dll;
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH)
    g_tls_cb_ran_fail = 1;
}
}  // namespace

#pragma section(".CRT$XLB", read)
__declspec(allocate(".CRT$XLB")) PIMAGE_TLS_CALLBACK g_tls_callbacks[] = {tls_callback, nullptr};

extern "C" __declspec(dllexport) std::uint32_t __stdcall fail_tls_cb_ran_value()
{
  return g_tls_cb_ran_fail;
}

// Touch the thread-local so the linker keeps the TLS directory; without a
// reference MSVC drops the __declspec(thread) variable and the directory.
extern "C" __declspec(dllexport) std::uint32_t __stdcall fail_thread_local_value()
{
  return g_thread_local_fail;
}

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID)
{
  if (reason == DLL_PROCESS_ATTACH)
    return FALSE;
  return TRUE;
}
