// language: C, file: modulo_backer.c — DLL de prova do backer
#include <windows.h>
#include <stdio.h>

__declspec(dllexport) int ModuleMain(char* saida, int capacidade) {
    HMODULE modulo = NULL;
    void* pc = (void*)&ModuleMain;
    RtlPcToFileHeader(pc, (PVOID*)&modulo);

    MEMORY_BASIC_INFORMATION mi = {0};
    VirtualQuery(pc, &mi, sizeof(mi));
    unsigned char* inicio = (unsigned char*)mi.AllocationBase;
    unsigned char* fim = inicio + mi.RegionSize;

    void* frames[32] = {0};
    USHORT total = RtlCaptureStackBackTrace(0, 32, frames, NULL);
    int dentro = 0, resolvidos = 0;
    for (USHORT i = 0; i < total; ++i) {
        unsigned char* f = (unsigned char*)frames[i];
        if (f >= inicio && f < fim) {
            ++dentro;
            HMODULE dono = NULL;
            RtlPcToFileHeader(f, (PVOID*)&dono);
            if (dono) ++resolvidos;
        }
    }
    _snprintf_s(saida, capacidade, _TRUNCATE,
                "{\"rtlpc\":%s,\"base\":\"%p\",\"frames\":%u,\"dentro\":%d,"
                "\"resolvidos\":%d}",
                modulo ? "true" : "false", (void*)inicio, total, dentro, resolvidos);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD motivo, LPVOID reservado) {
    (void)inst; (void)motivo; (void)reservado;
    return TRUE;
}
