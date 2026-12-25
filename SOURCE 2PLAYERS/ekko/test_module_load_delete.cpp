// language: C++, file: ekko/test_module_load_delete.cpp
// Module-backed sem arquivo persistente: grava a DLL, reabre so com DELETE
// (compartilhando leitura/escrita/delete), carrega com LoadLibraryW e fecha o
// handle de delete. O nome some; a imagem mapeada continua valida.
#include <windows.h>

#include <cstdio>
#include <fstream>
#include <vector>

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    std::ifstream f("modulo_backer.dll", std::ios::binary);
    std::vector<unsigned char> imagem((std::istreambuf_iterator<char>(f)),
                                      std::istreambuf_iterator<char>());
    if (imagem.empty()) { std::printf("{\"ok\":false,\"erro\":\"sem dll\"}\n"); return 1; }

    wchar_t temp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, temp);
    wchar_t destino[MAX_PATH] = {};
    wsprintfW(destino, L"%s2p_mod_%lu.dll", temp, GetCurrentProcessId());

    HANDLE escrita = CreateFileW(destino, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (escrita == INVALID_HANDLE_VALUE) {
        std::printf("{\"ok\":false,\"erro\":\"create\",\"gle\":%lu}\n", GetLastError());
        return 2;
    }
    DWORD escrito = 0;
    WriteFile(escrita, imagem.data(), static_cast<DWORD>(imagem.size()), &escrito, nullptr);
    CloseHandle(escrita);

    HANDLE apagar = CreateFileW(destino, DELETE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    HMODULE mod = LoadLibraryW(destino);
    const DWORD gle = GetLastError();
    if (apagar != INVALID_HANDLE_VALUE) CloseHandle(apagar);  // marca delecao
    const bool existe = GetFileAttributesW(destino) != INVALID_FILE_ATTRIBUTES;

    if (!mod) {
        std::printf("{\"ok\":false,\"erro\":\"load\",\"gle\":%lu}\n", gle);
        return 3;
    }
    using fn = int(*)(char*, int);
    auto funcao = reinterpret_cast<fn>(GetProcAddress(mod, "ModuleMain"));
    char saida[512] = {};
    if (funcao) funcao(saida, static_cast<int>(sizeof(saida) - 1));
    std::printf("{\"ok\":true,\"arquivo_existe\":%s,\"modulo\":%s}\n",
                existe ? "true" : "false", saida);
    return 0;
}
