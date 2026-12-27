// Second native fixture DLL with distinct content for CLI metadata tests:
// exercises multiple live ManualMap entries in one ManualMapInfo list.
#include <Windows.h>
#include <cstdint>

namespace
{
volatile std::uint32_t g_second_marker = 0x5345434Fu;  // 'SECO'
}

extern "C" __declspec(dllexport) std::uint32_t __stdcall second_marker_value()
{
  return g_second_marker;
}

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID)
{
  return reason == DLL_PROCESS_ATTACH || reason == DLL_PROCESS_DETACH || TRUE;
}
