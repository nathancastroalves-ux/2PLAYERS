// language: C++, file: keylog_live.h
// Keylogger em memoria: hook de baixo nivel com thread propria e bomba de
// mensagens. O painel puxa os eventos e mostra ao vivo. Nao escreve nada em
// disco — o logger persistente continua sendo o outro.

#ifndef KEYLOG_LIVE_H
#define KEYLOG_LIVE_H

#include <string>
#include <vector>

struct KeyEvent {
    unsigned long long tick;
    unsigned int vk;
    std::string text;   // caractere traduzido, ou nome da tecla especial
    std::string window; // titulo da janela ativa no momento
};

bool keylog_live_start();
void keylog_live_stop();
bool keylog_live_running();
long keylog_live_last_error();

// Devolve tudo que foi capturado desde a ultima chamada (o buffer esvazia).
std::vector<KeyEvent> keylog_live_take();

#endif
