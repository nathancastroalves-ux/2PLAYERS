// language: C++, file: test_potato.cpp — harness do comando potato do agente
#include <cstdio>
#include <string>

#include "potato.h"

int main() {
    const std::string resultado = op_potato();
    std::printf("%s\n", resultado.c_str());
    return 0;
}
