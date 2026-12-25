// language: C++, file: tests/discord_scan_test.cpp
//
// Regressao do scanner de memoria: planta um token com formato valido na
// propria memoria e exige que a varredura ache exatamente ele.
//
// Este teste existe por causa de um bug real: o laco de leitura avancava
// `got - 64`, e quando o resto da regiao tinha 64 bytes ou menos ele lia o
// mesmo pedaco para sempre — varria 1 GB sem ler nada, e nenhum token era
// achado. Qualquer regressao nesse avanco derruba este teste.

#include "../discord.h"

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

int main() {
    // <base64(id 19 digitos)> . <6> . <38>
    const char* planted =
        "MTQ2NDc0MTg3MTk0MjIzODI4MQ.Gk3xYz."
        "Lm9Qp2Rt5Vw8Xc1Nb4Md7Kf0Jg6Hs3La8Pe2Qr5Tu9";

    static volatile char* keep = nullptr;
    const size_t length = std::strlen(planted);
    keep = new char[length + 1];
    std::memcpy(const_cast<char*>(keep), planted, length + 1);

    int failures = 0;
    const std::string expected(planted, length);

    // 1) o token plantado e reconhecido como valido
    const bool valid = discord_debug_validate(expected) == 1;
    std::printf("  %s token plantado e valido\n", valid ? "ok  " : "FAIL");
    if (!valid) ++failures;

    // 2) o extrator acha o token num buffer comum (ASCII)
    const size_t ascii = discord_debug_harvest(expected.c_str(), expected.size()) / 1000;
    std::printf("  %s extrator acha o token em buffer ASCII\n", ascii >= 1 ? "ok  " : "FAIL");
    if (ascii < 1) ++failures;

    // 3) a varredura de processo acha o token na propria memoria
    const std::vector<std::string> found =
        read_process_memory_tokens(GetCurrentProcessId(), 256);
    bool hit = false;
    for (const std::string& token : found) {
        if (token == expected) hit = true;
    }
    std::printf("  %s varredura de memoria acha o token (%zu achado(s))\n",
                hit ? "ok  " : "FAIL", found.size());
    if (!hit) ++failures;

    // 4) token de formato invalido nao passa
    const std::string garbage = "MTQ2NDc0.z.z";
    const bool rejected = discord_debug_validate(garbage) == 0;
    std::printf("  %s lixo nao passa como token\n", rejected ? "ok  " : "FAIL");
    if (!rejected) ++failures;

    delete[] const_cast<char*>(keep);
    std::printf("\n%s\n", failures ? "FALHOU" : "todos os testes passaram");
    return failures ? 1 : 0;
}
