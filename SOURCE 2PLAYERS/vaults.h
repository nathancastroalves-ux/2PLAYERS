#ifndef VAULTS_H
#define VAULTS_H

#include <cstddef>
#include <cstdint>
#include <string>

struct VaultsStats {
    size_t files = 0;
    uint64_t bytes = 0;
};

VaultsStats collect_vault_artifacts(const std::wstring& out_dir);
std::string op_vaults();

#endif
