#include <windows.h>

void entry(void) {
    WCHAR path[MAX_PATH];
    const WCHAR name[] = L"decompai-control-b.txt";
    DWORD count = GetTempPathW(MAX_PATH, path);
    if (!count || count + sizeof(name) / sizeof(WCHAR) > MAX_PATH)
        ExitProcess(1);
    for (DWORD i = 0; i < sizeof(name) / sizeof(WCHAR); i++)
        path[count + i] = name[i];
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        ExitProcess(2);
    CloseHandle(file);
    ExitProcess(0);
}
