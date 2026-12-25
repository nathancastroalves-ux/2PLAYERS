// language: C++, file: hvnc.h
// HVNC: desktop oculto do Windows. O operador abre um navegador/app numa area de
// trabalho invisivel ao dono, captura e injeta mouse/teclado ali. E o que
// separa "RAT com painel" de operador de verdade — a tela real continua na
// frente da pessoa enquanto o trabalho acontece no desktop escondido.
#ifndef HVNC_H
#define HVNC_H

#include <string>

namespace hvnc {

// Abre o desktop oculto e roda `app` nele (vazio = explorer.exe).
bool start(const std::wstring& app);
void stop();
bool active();

// Ultimo quadro capturado, em JPEG base64. Vazio quando nao ha quadro ainda.
struct frame_info {
    std::string error;   // vazio = captura ok; senao o motivo
    int width = 0;
    int height = 0;
    std::string jpeg_base64;
    unsigned long long frames = 0;
};
frame_info latest();

// Entrada no desktop oculto. kind: "move", "down", "up", "key", "text".
void input_move(int x, int y);
void input_button(int x, int y, int button, bool down);
void input_key(int vk, bool down);
void input_text(const std::wstring& text);

}  // namespace hvnc

#endif
