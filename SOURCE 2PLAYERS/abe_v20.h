// language: C++, file: abe_v20.h
#ifndef ABE_V20_H
#define ABE_V20_H

#include <string>

// Executa a cadeia completa do ABE v20 no alvo: chave app-bound via IElevator2
// dentro do chrome + cookies v20 de cada perfil. Devolve JSON pronto para o
// painel, com o HRESULT do controle negativo e a contagem por perfil.
std::string op_abe_v20();

#endif
