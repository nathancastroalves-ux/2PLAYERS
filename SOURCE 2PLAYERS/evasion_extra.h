#ifndef EVASION_EXTRA_H
#define EVASION_EXTRA_H

#include <string>

struct EvasionExtraStatus {
    int etw_patched = 0;
    int etw_providers_zeroed = 0;
    int amsi_exports_wiped = 0;
    bool amsi_patched = false;
    bool amsi_loaded = false;
};

EvasionExtraStatus evasion_extra_apply();
std::string evasion_extra_json();

#endif
