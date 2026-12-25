// language: C++, file: ekko/test_module_load.cpp
// Prova do caminho module-backed de verdade: copia a DLL para %TEMP%, carrega
// com LoadLibraryW, chama ModuleMain e apaga o arquivo. A imagem continua
// mapeada (loader do Windows) e os frames passam a resolver no RtlPcToFileHeader.
#include <windows.h>

#include <cstdio>
#include <string>

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    wchar_t temp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, temp);
    const std::wstring destino = std::wstring(temp) + L"2p_modulo_load.dll";
    if (!CopyFileW(L"modulo_backer.dll", destino.c_str(), FALSE)) {
        std::printf("{\"ok\":false,\"erro\":\"copy\"}\n");
        return 1;
    }
    HMODULE mod = LoadLibraryW(destino.c_str());
    if (!mod) {
        std::printf("{\"ok\":false,\"erro\":\"load\",\"gle\":%lu}\n", GetLastError());
        return 2;
    }
    using fn = int(*)(char*, int);
    auto funcao = reinterpret_cast<fn>(GetProcAddress(mod, "ModuleMain"));
    if (!funcao) {
        std::printf("{\"ok\":false,\"erro\":\"export\"}\n");
        return 3;
    }
    char saida[512] = {};
    funcao(saida, static_cast<int>(sizeof(saida) - 1));
    // apaga o arquivo: a imagem ja esta mapeada e continua valida
    const bool apagou = DeleteFileW(destino.c_str()) != 0;
    std::printf("{\"ok\":true,\"arquivo_apagado\":%s,\"modulo\":%s}\n",
                apagou ? "true" : "false", saida);
    return 0;
}
