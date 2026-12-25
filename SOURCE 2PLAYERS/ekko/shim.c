// language: C, file: shim.c, target: Windows x64, MinGW gcc 16
// Modulo real (DLL) para o caminho module-backed: as frames do chamador
// pertencem a um modulo carregado, com .pdata de verdade. Sem escrita na pilha
// e sem troca de retorno, entao e CET-safe.
#include <windows.h>

__declspec(dllexport) unsigned long long shim_capture(void* captura, void** frames,
                                                      unsigned long max) {
    typedef unsigned short(WINAPI* Fn)(unsigned long, unsigned long, void**, void*);
    Fn fn = (Fn)captura;
    return fn(0, max, frames, 0);
}
