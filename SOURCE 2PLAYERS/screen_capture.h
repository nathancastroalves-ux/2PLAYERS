// language: C++, file: screen_capture.h
// Motor de captura de tela do agente.
//   DXGI Desktop Duplication -> formato do desktop respeitado (HDR/10-bit incluido)
//   GDI BitBlt                -> reserva quando a duplicacao nao abre
//   JPEG via WIC              -> fabrica criada uma vez, nao por quadro
//
// Substitui o caminho "captura -> PNG" do dxgi_capture.cpp, que era a causa de
// tela preta e de 2 fps nas maquinas com HDR, GPU hibrida ou sessao remota.

#ifndef SCREEN_CAPTURE_H
#define SCREEN_CAPTURE_H

#include <cstdint>
#include <vector>

namespace screen_capture {

struct raw_frame {
    std::vector<unsigned char> bgra;  // ja na escala pedida
    int width = 0;
    int height = 0;
    int source_width = 0;             // resolucao real do monitor
    int source_height = 0;
    bool changed = false;
    bool from_gdi = false;
    bool hdr = false;
    uint64_t hash = 0;
};

// monitor: indice do output (0 = primeiro). scale_percent: 10..100.
void configure(int monitor, int scale_percent);

// Captura um quadro. Devolve false quando nao ha nada para capturar agora:
// painel bloqueado, duplicacao perdida no meio, area de trabalho segura.
// Nesse caso `state` diz o motivo para o painel mostrar texto em vez de preto.
enum class state_code { ok, no_change, access_lost, secure_desktop, no_output };
state_code grab(raw_frame& out);

// Codifica o quadro em JPEG (qualidade 10..95).
bool encode_jpeg(const raw_frame& frame, int quality,
                 std::vector<unsigned char>& jpeg);

// Descreve o estado atual para o painel: "ok", "locked", "secure".
const char* state_name(state_code code);

// Dimensoes do monitor alvo (sem capturar).
bool monitor_size(int& width, int& height);

void shutdown();

}  // namespace screen_capture

#endif
