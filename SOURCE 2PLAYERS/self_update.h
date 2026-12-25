// language: C++, file: self_update.h
// Update A/B com reversao: baixa, troca, espera o novo agente provar que
// subiu (heartbeat) e, se nao provar, devolve o binario anterior.
//
// O processo de aplicacao roda a partir da copia ANTIGA ainda em memoria, entao
// ele sobrevive a troca do arquivo e consegue desfazer.

#ifndef SELF_UPDATE_H
#define SELF_UPDATE_H

#include <string>

// Chamado pelo agente depois de baixar o executavel novo para `staged_path`.
// Copia o atual para o backup, sobe o aplicador destacado e encerra o
// processo. Nunca retorna em caso de sucesso.
bool self_update_launch(const std::wstring& staged_path);

// Modo `--apply-update`: le GRABBER_UPDATE_TARGET / NEXT / ACK do ambiente.
// Retorna true quando o resultado final (novo ou restaurado) esta no lugar.
bool self_update_apply_mode();

// Marca o heartbeat bom. O aplicador espera este arquivo ficar mais novo que
// o inicio da troca; sem ele, reverte.
void self_update_ack_touch();

#endif
