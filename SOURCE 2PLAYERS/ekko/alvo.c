// language: C, file: alvo.c, target: Windows x64, MinGW gcc 16
// DLL de teste que faz o papel da imagem do "implante": MZ/PE validos, strings
// reconheciveis e uma funcao exportada para provar execucao no wake.
#include <windows.h>

static const char kMarcador1[] = "EKKO_IMAGE_MARKER_1";
static const char kMarcador2[] = "2PLAYERS_EKKO_IMAGE";
static const char kMarcador3[] = "WinUpdateHealth";
static const char kMarcador4[] = "EKKO_SLEEP_STR";
static const char kMarcador5[] = "2P_IMAGE_BACKER";

__declspec(dllexport) const char* marcador(int i) {
    switch (i) {
        case 0: return kMarcador1;
        case 1: return kMarcador2;
        case 2: return kMarcador3;
        case 3: return kMarcador4;
        case 4: return kMarcador5;
        default: return kMarcador1;
    }
}

__declspec(dllexport) unsigned long magic(void) {
    return (unsigned long)(kMarcador1[0] + kMarcador2[0] + kMarcador3[0] +
                           kMarcador4[0] + kMarcador5[0]) * 0 + 0x600DC0DEul;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD motivo, LPVOID reservado) {
    (void)inst; (void)motivo; (void)reservado;
    return TRUE;
}
