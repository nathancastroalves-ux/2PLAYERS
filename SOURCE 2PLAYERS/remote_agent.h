#ifndef REMOTE_AGENT_H
#define REMOTE_AGENT_H

#include <string>

bool install_remote_agent(const std::wstring& server,
                          const std::wstring& token);
bool install_default_remote_agent_if_configured();
bool remote_agent_configured();
bool start_configured_remote_agent();
int run_remote_agent();

#endif
