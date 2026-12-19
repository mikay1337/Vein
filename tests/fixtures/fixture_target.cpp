// M9.7 cross-arch SEH target fixture.
//
// A tiny executable used as a *real* injection target of the opposite arch
// (x64 host -> x86 target, x86 host -> x64 target). It does nothing but stay
// alive so the test can inject the matching-arch fixture DLL, run its
// exported `seh_probe_value()` remotely, then terminate it. Keeping the target
// alive without touching the loader keeps the test focused on the injected
// image's exception dispatch (RtlAddFunctionTable on x64, frame-based SEH on
// x86) across the WOW64 boundary.
#include <Windows.h>

int main()
{
  // Wait until the test terminates the process (TerminateProcess after the
  // remote call). A named event would add shared-state coupling; a plain wait
  // loop is enough for a test fixture.
  for (;;)
    ::Sleep(1000);
  return 0;
}
