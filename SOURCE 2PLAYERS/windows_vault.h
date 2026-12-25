#ifndef WINDOWS_VAULT_H
#define WINDOWS_VAULT_H

#include <cstddef>
#include <string>

size_t collect_windows_vault(const std::wstring& out_dir,
                             bool include_blobs = true);

size_t collect_dpapi_artifacts(const std::wstring& out_dir);

#endif
