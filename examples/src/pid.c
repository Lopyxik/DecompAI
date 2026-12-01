#include <windows.h>

__declspec(dllexport) const char marker[] = "DECOMPAI-DEMO-PID-V1";
void entry(void) {
    DWORD pid = GetCurrentProcessId();
    ExitProcess(pid == 0);
}
