// language: C++, file: shim_probe.cpp, target: Windows x64, MinGW g++ 16
// Mede frames de chamador quando a captura parte de um MODULO real (shim.dll)
// versus uma alocacao privada. Objetivo do item 1: provar que execucao
// module-backed zera a moldura orfa e sobrevive ao CET (normal call/ret).
#include <windows.h>
#include <psapi.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

struct Modulo {
    uintptr_t base;
    size_t tamanho;
};

std::vector<Modulo> modulos() {
    std::vector<Modulo> lista;
    HMODULE mods[1024] = {};
    DWORD needed = 0;
    if (!EnumProcessModulesEx(GetCurrentProcess(), mods, sizeof(mods), &needed,
                              LIST_MODULES_ALL))
        return lista;
    for (DWORD i = 0; i < needed / sizeof(HMODULE) && i < 1024; ++i) {
        MODULEINFO info{};
        if (!GetModuleInformation(GetCurrentProcess(), mods[i], &info, sizeof(info)))
            continue;
        lista.push_back({reinterpret_cast<uintptr_t>(info.lpBaseOfDll), info.SizeOfImage});
    }
    return lista;
}

unsigned orfas(const std::vector<Modulo>& mods, void** frames, unsigned n) {
    unsigned total = 0;
    for (unsigned i = 0; i < n; ++i) {
        const uintptr_t a = reinterpret_cast<uintptr_t>(frames[i]);
        bool achou = false;
        for (const Modulo& m : mods) {
            if (a >= m.base && a < m.base + m.tamanho) { achou = true; break; }
        }
        if (!achou) ++total;
    }
    return total;
}

std::wstring dir_do_exe() {
    wchar_t path[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring s(path);
    return s.substr(0, s.find_last_of(L'\\') + 1);
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const auto captura = GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                        "RtlCaptureStackBackTrace");
    if (!captura) return 1;
    const std::wstring dll_path = dir_do_exe() + L"shim.dll";
    HMODULE shim = LoadLibraryW(dll_path.c_str());
    if (!shim) {
        std::printf("{\"ok\":false,\"erro\":\"shim.dll\"}\n");
        return 2;
    }
    const auto shim_capture = reinterpret_cast<unsigned long long (*)(
        void*, void**, unsigned long)>(GetProcAddress(shim, "shim_capture"));
    if (!shim_capture) {
        std::printf("{\"ok\":false,\"erro\":\"export\"}\n");
        return 3;
    }
    const std::vector<Modulo> mods = modulos();
    void* frames[64] = {};
    const unsigned long long n = shim_capture(
        reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(captura)), frames, 64);
    unsigned orfas_shim = 0;
    for (unsigned i = 0; i < n && i < 64; ++i) {
        const uintptr_t a = reinterpret_cast<uintptr_t>(frames[i]);
        bool achou = false;
        for (const Modulo& m : mods) {
            if (a >= m.base && a < m.base + m.tamanho) { achou = true; break; }
        }
        if (!achou) ++orfas_shim;
    }
    std::printf("{\"ok\":true,\"shim\":{\"frames\":%llu,\"orfas\":%u},"
                "\"dll\":\"shim.dll\"}\n", n, orfas_shim);
    return 0;
}
