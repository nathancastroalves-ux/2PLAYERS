// language: C++, file: test_module_backer.cpp
// Mede antes/depois do link no PEB: mapeia a mesma DLL manualmente sem link e
// com link e compara RtlPcToFileHeader + frames resolvidos dentro da imagem.
#include <windows.h>

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#include "module_loader.h"

static std::vector<unsigned char> ler(const char* caminho) {
    std::ifstream f(caminho, std::ios::binary);
    return std::vector<unsigned char>((std::istreambuf_iterator<char>(f)),
                                      std::istreambuf_iterator<char>());
}

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const auto imagem = ler("modulo_backer.dll");
    if (imagem.empty()) { std::printf("{\"erro\":\"sem dll\"}\n"); return 1; }

    SetEnvironmentVariableW(L"2P_MODULE_LINK", L"0");
    const module_result antes = load_module_image(imagem, "ModuleMain");
    SetEnvironmentVariableW(L"2P_MODULE_LINK", L"1");
    const module_result depois = load_module_image(imagem, "ModuleMain");

    SetEnvironmentVariableW(L"2P_MODULE_LINK", L"0");
    SetEnvironmentVariableW(L"2P_LDR_INDEX", L"0");
    SetEnvironmentVariableW(L"2P_INV_TABLE", L"1");
    const module_result inv = load_module_image(imagem, "ModuleMain");

    SetEnvironmentVariableW(L"2P_MODULE_LINK", L"1");
    const module_result ambos = load_module_image(imagem, "ModuleMain");

    SetEnvironmentVariableW(L"2P_INV_TABLE", L"0");
    const module_result depois2 = load_module_image(imagem, "ModuleMain");

    std::printf("{\"antes\":%s,\"depois\":%s,\"inv\":%s,\"ambos\":%s,\"depois2\":%s}\n",
                antes.output.c_str(), depois.output.c_str(), inv.output.c_str(),
                ambos.output.c_str(), depois2.output.c_str());
    return 0;
}
