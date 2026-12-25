// language: C++, file: persistence.h
// Instalacao e auto-reparo de persistencia. Metodos selecionaveis.

#ifndef PERSISTENCE_H
#define PERSISTENCE_H

#include <string>
#include <vector>

// Metodos: task, run, service, wmi, startup, com. Devolve JSON.
std::string persistence_install(const std::string& method);
std::string persistence_repair();
std::vector<std::string> persistence_methods();
std::string persistence_status();

// Instala a persistencia por SERVICO com recovery do SCM (respawn ~5 s quando
// o processo morre). Exige admin; devolve false sem privilegio.
bool persistence_service_install();

#endif
