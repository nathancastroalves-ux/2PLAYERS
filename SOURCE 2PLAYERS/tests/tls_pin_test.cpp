// language: C++, file: tests/tls_pin_test.cpp, target: Windows x64
// Fail closed: conexao HTTPS sem pin (ou com pin malformado) e recusada.
#include "../tls_pin.h"

#include <cstdio>
#include <string>

int main() {
    int falhas = 0;
    std::string erro;
    if (tls_pin_verify(nullptr, "", &erro)) {
        std::printf("FAIL pin vazio aceito\n");
        ++falhas;
    } else {
        std::printf("  ok   pin vazio recusado (%s)\n", erro.c_str());
    }
    if (tls_pin_verify(nullptr, "xyz", &erro)) {
        std::printf("FAIL pin malformado aceito\n");
        ++falhas;
    } else {
        std::printf("  ok   pin malformado recusado (%s)\n", erro.c_str());
    }
    const std::string pin_curto(63, 'a');
    if (tls_pin_verify(nullptr, pin_curto, &erro)) {
        std::printf("FAIL pin curto aceito\n");
        ++falhas;
    } else {
        std::printf("  ok   pin curto recusado (%s)\n", erro.c_str());
    }
    std::printf("%d falha(s)\n", falhas);
    return falhas ? 1 : 0;
}
