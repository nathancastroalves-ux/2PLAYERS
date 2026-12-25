// language: C++, file: anti_forensics.h
// Anti-forense do agente: rastro do proprio binario, nao limpeza cega do
// sistema. Cada passo reporta o que fez.

#ifndef ANTI_FORENSICS_H
#define ANTI_FORENSICS_H

#include <string>
#include <vector>

// Executa a limpeza. `logs` liga a limpeza de logs de evento (ruidosa, opt-in).
// `extras` sao caminhos para apagar com sobrescrita (arquivos ou pastas).
// Devolve JSON {"ok":true,"steps":N,"detalhe":{...}}.
std::string anti_forensics_run(bool logs, const std::vector<std::wstring>& extras);

#endif
