// language: C++, file: module_loader.h
// Modulos em memoria: DLL assinada por tenant, baixada e executada sem tocar o
// disco. A capacidade (coleta, HVNC, proxy) passa a ser entregue por modulo,
// sem rebuild nem update do implante.

#ifndef MODULE_LOADER_H
#define MODULE_LOADER_H

#include <string>
#include <vector>

struct module_result {
    bool ok = false;
    std::string output;
    std::string error;
};

// Mapeia a DLL na memoria do processo atual, resolve imports/reloc/TLS, chama
// DllMain(DLL_PROCESS_ATTACH) e a export "ModuleMain" com a assinatura:
//   extern "C" int ModuleMain(char* saida, int capacidade);
// Devolve o que a export escreveu (UTF-8/ASCII) e o retorno dela.
module_result load_module_image(const std::vector<unsigned char>& image,
                                const std::string& export_name);

// Igual ao load_module_image, mas INICIA a export de forma assincrona:
// TpAllocWork/TpPostWork (2 tentativas) e fallback CreateThread. Usado pelo
// loader para o agente (AgentMain), que roda em loop proprio.
module_result start_module_image(const std::vector<unsigned char>& image,
                                 const std::string& export_name);

#endif
