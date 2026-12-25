// language: C++, file: test_abe_v20.cpp — harness do modulo do agente
#include <cstdio>
#include <string>

#include "abe_v20.h"

int main() {
    const std::string resultado = op_abe_v20();
    std::printf("%s\n", resultado.c_str());
    return 0;
}
