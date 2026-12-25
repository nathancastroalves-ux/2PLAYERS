// language: C++, file: capabilities.h, target: Windows 10/11 x64
// Probe de defesas em runtime: estado do Defender, ASR, SAC, LSA protection,
// VBS/HVCI, Administrator Protection, MOTW e proxy WinHTTP. Cacheado; o
// resultado vira telemetria de capacidade no heartbeat e no comando
// "capabilities".
#ifndef CAPABILITIES_H
#define CAPABILITIES_H

#include <string>
#include <vector>

namespace cap {

struct Probe {
    unsigned long build = 0;
    bool defender_running = false;
    bool defender_known = false;
    bool realtime = false;
    bool realtime_known = false;
    int sac_state = -1;              // -1 desconhecido, 0 off, 1 enforced, 2 eval
    bool lsa_protected = false;
    bool vbs = false;
    bool hvci = false;
    int admin_approval_mode = 0;     // TypeOfAdminApprovalMode; 2 = Admin Protection
    bool motw = false;
    std::string proxy_mode;          // direct | manual | pac | auto | unknown
    std::string proxy_server;
    std::vector<std::string> asr_block;
    std::vector<std::string> asr_audit;
    std::vector<std::string> reasons;
    std::string summary;             // ok | degraded
    std::string lsass_strategy;      // werfaultsecure | ntopenprocess
    std::string validated;            // data do probe
};

// Cache de 60 s; refresh=true forca nova leitura dos registros/servicos.
Probe probe(bool refresh = false);

// JSON pronto para o heartbeat e para o comando "capabilities".
std::string json(bool refresh = false);

// Testa se uma regra ASR (GUID) esta em Block no snapshot corrente.
bool asr_blocked(const std::string& guid);

}  // namespace cap

#endif
