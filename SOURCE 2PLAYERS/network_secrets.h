#ifndef NETWORK_SECRETS_H
#define NETWORK_SECRETS_H

#include <cstddef>
#include <string>

struct NetworkSecretsStats {
    size_t wifi_profiles = 0;
    size_t vpn_files = 0;
    bool proxy_captured = false;
};

NetworkSecretsStats collect_network_secrets(
    const std::wstring& out_dir);

#endif
