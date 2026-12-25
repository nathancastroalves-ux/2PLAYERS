// language: C, file: potato_client.c, target: Windows x64, MinGW gcc 16
// Cliente de teste para o pipeline do Potato: roda como LocalSystem (via SCM),
// conecta no named pipe do probe e fica vivo ate o probe fechar.
#include <windows.h>

int main(void) {
    const wchar_t* pipe = L"\\\\.\\pipe\\2p_potato_fixed";
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 40 && h == INVALID_HANDLE_VALUE; ++i) {
        h = CreateFileW(pipe, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0,
                        NULL);
        if (h == INVALID_HANDLE_VALUE) Sleep(250);
    }
    if (h == INVALID_HANDLE_VALUE) return 2;
    DWORD escrito = 0;
    WriteFile(h, "system-client", 13, &escrito, NULL);
    Sleep(30000);
    CloseHandle(h);
    return 0;
}
