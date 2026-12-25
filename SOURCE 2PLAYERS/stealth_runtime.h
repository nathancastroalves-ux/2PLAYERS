#ifndef STEALTH_RUNTIME_H
#define STEALTH_RUNTIME_H

#include <string>

std::wstring disguised_host_path();
std::wstring persistence_task_name();
bool install_stealth_runtime();
bool start_resident_runtime();
int run_resident_runtime();

#endif
