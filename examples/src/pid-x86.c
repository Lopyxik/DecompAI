#include <windows.h>

volatile const char marker[] = "DECOMPAI-DEMO-PID-V1";
void entry(void) {
    DWORD pid = GetCurrentProcessId();
    ExitProcess(pid == 0 || marker[0] == 0);
}
