// language: C++, file: clipper.h
// Clipper: troca endereco de carteira no clipboard do alvo. E a funcao com
// melhor retorno por linha do mercado: a vitima copia o endereco de destino,
// cola no site da exchange e paga para a carteira do operador.
#ifndef CLIPPER_H
#define CLIPPER_H

#include <string>

namespace clipper {

// Liga o monitor. `addresses` no formato "btc:1Abc...,eth:0x...,trx:T...,xmr:4..."
void start(const std::string& addresses);
void stop();
bool active();
// Quantas trocas desde o start (para o painel mostrar que esta vivo).
unsigned long long swaps();

}  // namespace clipper

#endif
