#include "../remote_agent.h"

#include <windows.h>

#include <string>

int wmain(int argc, wchar_t** argv) {
    std::wstring server;
    std::wstring token;
    for (int i = 1; i < argc; ++i) {
        const std::wstring argument = argv[i];
        if (argument.rfind(L"--server=", 0) == 0) {
            server = argument.substr(9);
        } else if (argument.rfind(L"--token=", 0) == 0) {
            token = argument.substr(8);
        }
    }
    SetEnvironmentVariableW(L"GRABBER_AGENT_SERVER_URL", server.c_str());
    SetEnvironmentVariableW(L"GRABBER_AGENT_TOKEN", token.c_str());
    SetEnvironmentVariableW(L"GRABBER_AGENT_TEST_SECONDS", L"20");
    return run_remote_agent();
}
