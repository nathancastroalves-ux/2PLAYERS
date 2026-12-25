#ifndef DEVELOPER_SECRETS_H
#define DEVELOPER_SECRETS_H

#include <cstddef>
#include <string>

struct DeveloperSecretsStats {
    size_t files = 0;
    size_t environment_entries = 0;
};

DeveloperSecretsStats collect_developer_secrets(
    const std::wstring& out_dir,
    bool include_environment = true);

DeveloperSecretsStats collect_developer_secrets_from(
    const std::wstring& source_root,
    const std::wstring& out_dir,
    bool include_environment);

#endif
