// M4 fixture whose DllMain returns FALSE: ManualMap must fail at the
// DllMain stage with module_result reporting the FALSE return.

#include <Windows.h>

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID)
{
  if (reason == DLL_PROCESS_ATTACH)
    return FALSE;
  return TRUE;
}
