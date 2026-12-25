// language: C, file: dpapi.c, target: Windows x64, MinGW gcc 16
// Protege/desprotege bytes com DPAPI do usuario atual. Usado pelo painel para
// guardar a chave de cifra em repouso (data/atrest.key) sem texto da chave.
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>

static int ler(const wchar_t* caminho, BYTE** dados, DWORD* n) {
    HANDLE f = CreateFileW(caminho, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER t;
    if (!GetFileSizeEx(f, &t) || t.QuadPart <= 0 || t.QuadPart > 65536) { CloseHandle(f); return 0; }
    BYTE* b = (BYTE*)VirtualAlloc(NULL, (SIZE_T)t.QuadPart, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD l = 0;
    if (!b || !ReadFile(f, b, (DWORD)t.QuadPart, &l, NULL)) { CloseHandle(f); return 0; }
    CloseHandle(f);
    *dados = b;
    *n = l;
    return 1;
}
static int escrever(const wchar_t* caminho, const BYTE* dados, DWORD n) {
    HANDLE f = CreateFileW(caminho, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    const int ok = WriteFile(f, dados, n, &w, NULL) && w == n;
    CloseHandle(f);
    return ok;
}
int main(int argc, char** argv) {
    if (argc < 4) {
        printf("uso: dpapi protect|unprotect <in> <out>\n");
        return 1;
    }
    wchar_t in[MAX_PATH], out[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, argv[2], -1, in, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, argv[3], -1, out, MAX_PATH);
    BYTE* dados = NULL;
    DWORD n = 0;
    if (!ler(in, &dados, &n)) { printf("{\"ok\":false,\"erro\":\"read\"}\n"); return 2; }
    DATA_BLOB entrada = {n, dados}, saida = {0, NULL};
    BOOL ok = FALSE;
    if (_stricmp(argv[1], "protect") == 0) {
        ok = CryptProtectData(&entrada, L"2p-atrest", NULL, NULL, NULL,
                              CRYPTPROTECT_UI_FORBIDDEN, &saida);
    } else {
        ok = CryptUnprotectData(&entrada, NULL, NULL, NULL, NULL,
                                CRYPTPROTECT_UI_FORBIDDEN, &saida);
    }
    int rc = 0;
    if (ok && saida.pbData && saida.cbData) {
        if (!escrever(out, saida.pbData, saida.cbData)) rc = 4;
        LocalFree(saida.pbData);
    } else {
        rc = 3;
    }
    VirtualFree(dados, 0, MEM_RELEASE);
    return rc;
}
