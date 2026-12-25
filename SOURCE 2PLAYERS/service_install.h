// language: C++, file: service_install.h
// Instalacao como servico de sistema.
//
// O alvo recebe o agente dentro de um instalador que ja pede admin, entao a
// maior parte das execucoes tem elevacao. Com ela o agente nao precisa viver
// no perfil do usuario: vira servico LocalSystem, que sobe no boot e roda
// fora da sessao. O comando do servico imita um svchost (-k netsvcs), que e
// exatamente o que o Gerenciador de Tarefas mostra.
//
// Nao usa injeccao nem mexe no netsvcs real: e um processo proprio com o nome
// e a linha de comando de um svchost. Injeccao derrubaria servicos do sistema
// se algo falhasse, e assinaria o comportamento que o Defender persegue.

#ifndef SERVICE_INSTALL_H
#define SERVICE_INSTALL_H

#include <string>

namespace service_host {

// Copia o modulo para ProgramData, cria/atualiza o servico e sobe.
// Devolve false sem elevacao ou se o SCM negar.
bool install();

bool is_installed();

}  // namespace service_host

#endif
