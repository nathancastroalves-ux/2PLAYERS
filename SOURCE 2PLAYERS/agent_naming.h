// language: C++, file: agent_naming.h
// Nomes derivados por instalacao. Um sample nao pode valer como assinatura da
// frota inteira: tarefa, servico, Run, atalho, CLSID, filtro WMI, mutex e o
// proprio nome do executavel saem de uma semente estavel da maquina.
//
// Semente = MachineGuid + nome do computador, hash FNV-1a 64. Nao precisa de
// arquivo, nao precisa de admin, e a mesma em todas as variantes do agente
// (loader, mapeado, residente) porque todas leem o mesmo registro.

#ifndef AGENT_NAMING_H
#define AGENT_NAMING_H

#include <string>

namespace naming {

// 6 caracteres hex, estaveis na maquina e diferentes entre maquinas.
std::wstring suffix();

// Pasta e caminho do hospedeiro disfarcado (copias do binario em uso).
std::wstring host_folder();
std::wstring host_path();

// Pasta de estado (logs, id de instalacao).
std::wstring state_dir();

// Nomes de persistencia. Todos derivados, nenhum compartilhado entre alvos.
std::wstring run_value();
std::wstring service_name();
std::wstring startup_link_name();
std::wstring startup_link_path();
std::wstring com_clsid();          // "{XXXXXXXX-...}"
std::wstring com_key_path();
std::wstring wmi_filter_name();
std::wstring task_guid();          // GUID da tarefa, igual para user e SYSTEM
std::wstring mutex_name(const wchar_t* role);

// Nome do processo que o loader assume no gerenciador de tarefas.
std::wstring process_file_name();

}  // namespace naming

#endif

