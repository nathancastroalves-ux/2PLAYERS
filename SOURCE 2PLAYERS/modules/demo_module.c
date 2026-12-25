// language: C, file: modules/demo_module.c
// Modulo de referencia: prova o caminho "DLL em memoria" ponta a ponta.
// A export recebe o buffer de saida do agente e devolve 0 em sucesso.

__declspec(dllexport) int ModuleMain(char* saida, int capacidade) {
    const char* texto = "modulo 2players: carregado em memoria";
    int i = 0;
    if (!saida || capacidade < 2) return -1;
    while (texto[i] && i < capacidade - 1) {
        saida[i] = texto[i];
        ++i;
    }
    saida[i] = '\0';
    return 0;
}
