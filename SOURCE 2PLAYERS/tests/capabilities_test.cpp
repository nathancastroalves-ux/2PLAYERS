// language: C++, file: tests/capabilities_test.cpp
// Contrato do probe de capacidade: JSON com as chaves que o painel consome,
// summary coerente com reasons e estrategia de LSASS sempre valida.
#include "../capabilities.h"

#include <cstdio>
#include <string>

static int ok = 0;
static int falhou = 0;

static void check(const char* nome, bool cond, const std::string& detalhe = {}) {
    if (cond) {
        ++ok;
        std::printf("  ok   %s%s%s\n", nome, detalhe.empty() ? "" : "  (",
                    detalhe.empty() ? "" : detalhe.c_str());
    } else {
        ++falhou;
        std::printf("  FAIL %s%s%s\n", nome, detalhe.empty() ? "" : "  (",
                    detalhe.empty() ? "" : detalhe.c_str());
    }
}

static bool tem(const std::string& texto, const char* agulha) {
    return texto.find(agulha) != std::string::npos;
}

int main() {
    const std::string saida = cap::json(true);
    const cap::Probe p = cap::probe(true);

    check("json nao vazio", !saida.empty(), std::to_string(saida.size()) + " bytes");
    check("tem summary", tem(saida, "\"summary\":"));
    check("tem reasons", tem(saida, "\"reasons\":["));
    check("tem defender", tem(saida, "\"defender\":{\"service\":"));
    check("tem sac", tem(saida, "\"sac\":{\"state\":"));
    check("tem lsa_protection", tem(saida, "\"lsa_protection\":"));
    check("tem asr block/audit", tem(saida, "\"asr\":{\"block\":") && tem(saida, "\"audit\":"));
    check("tem proxy", tem(saida, "\"proxy\":{\"mode\":"));
    check("tem strategies", tem(saida, "\"strategies\":{\"lsass\":"));
    check("tem validated", tem(saida, "\"validated\":\""));
    check("summary coerente",
          (p.summary == "ok" && p.reasons.empty()) ||
              (p.summary == "degraded" && !p.reasons.empty()) ||
              (p.summary != "ok" && p.summary != "degraded"),
          p.summary + "/" + std::to_string(p.reasons.size()));
    check("estrategia de lsass valida",
          p.lsass_strategy == "werfaultsecure" || p.lsass_strategy == "ntopenprocess",
          p.lsass_strategy);
    check("runasppl decide a rota",
          (p.lsa_protected && p.lsass_strategy == "werfaultsecure") ||
              (!p.lsa_protected && p.lsass_strategy == "ntopenprocess"));
    check("guid inexistente nao e block", !cap::asr_blocked("00000000-0000-0000-0000-000000000000"));
    check("build plausivel", p.build == 0 || p.build >= 7600, std::to_string(p.build));

    std::printf("\n%d ok, %d falha(s)\n", ok, falhou);
    return falhou ? 1 : 0;
}
