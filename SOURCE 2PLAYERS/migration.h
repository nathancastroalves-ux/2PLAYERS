// language: C++, file: migration.h
// Injecao literal do agent_stage.dll em explorer.exe (usuario) ou svchost.exe
// (SYSTEM), com handoff do mutex do agente.
#ifndef MIGRATION_H
#define MIGRATION_H

#include <string>

bool migration_inject_stage(const std::string& stage_bytes,
                            std::wstring& target,
                            std::string& error);
void migration_schedule_handoff();

#endif
