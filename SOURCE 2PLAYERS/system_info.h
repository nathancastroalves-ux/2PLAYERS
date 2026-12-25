#ifndef SYSTEM_INFO_H
#define SYSTEM_INFO_H

#include <cstddef>
#include <string>

struct SystemInventoryStats {
    size_t processes = 0;
    size_t drives = 0;
};

SystemInventoryStats collect_system_inventory(
    const std::wstring& out_dir);

#endif
