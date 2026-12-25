// language: C, file: hold.c, target: Windows x64
// Wrapper para rodll32: mantem o processo do host assinado vivo e carrega
// 2pagent.dll do mesmo diretorio (o agente real, com config no rodape).
#include <windows.h>

static HMODULE g_self = nullptr;

static void load_agent(void) {
    wchar_t path[MAX_PATH] = {};
    const DWORD n = GetModuleFileNameW(g_self, path, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    wchar_t* slash = wcsrchr(path, L'\\');
    if (!slash) return;
    wcscpy(slash + 1, L"2pagent.dll");
    LoadLibraryW(path);
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = instance;
        DisableThreadLibraryCalls(instance);
    }
    return TRUE;
}

__declspec(dllexport) void CALLBACK Hold(HWND hwnd, HINSTANCE instance, LPSTR cmd, int show) {
    (void)hwnd;
    (void)instance;
    (void)cmd;
    (void)show;
    load_agent();
    Sleep(INFINITE);
}
