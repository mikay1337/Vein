// M4 fixture whose DllMain returns FALSE: ManualMap must fail at the
// DllMain stage with module_result reporting the FALSE return.
//
// M9 C4 (P1-2): it statically imports version.dll, which the test process does
// not normally have loaded. The Imports stage therefore has to LoadLibraryW it,
// and a failed map must FreeLibrary it again - the test asserts the module is
// gone afterwards (and that an already-loaded module keeps its reference).

#include <Windows.h>
#include <winver.h>

#pragma comment(lib, "version.lib")

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID)
{
  if (reason == DLL_PROCESS_ATTACH)
  {
    DWORD ignored = 0;
    // Reference the import so the linker keeps version.dll in the import table.
    (void)::GetFileVersionInfoSizeW(L"", &ignored);
    return FALSE;
  }
  return TRUE;
}
