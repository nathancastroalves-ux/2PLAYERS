// language: C++, file: screen_stream.h
// Canal ao vivo do agente: video por WebSocket (upload) + input por um segundo
// WebSocket (download). Duas conexoes de proposito: o WinHTTP nao garante
// send e receive simultaneos no mesmo handle, e aqui cada thread manda em um.

#ifndef SCREEN_STREAM_H
#define SCREEN_STREAM_H

#include <string>

// Sobe as duas threads. `server` e a base (https://xxx.trycloudflare.com ou
// http://127.0.0.1:8787). Devolve false se nao houver base valida.
bool screen_stream_start(const std::wstring& server, const std::wstring& token,
                         const std::wstring& agent_id);

bool screen_stream_start_ctrl(const std::wstring& server, const std::wstring& token,
                              const std::wstring& agent_id);

void screen_stream_stop();

// true quando o canal de video esta conectado agora (o fallback HTTP do
// remote_agent so age quando isto e false).
bool screen_stream_active();

// fps alvo sendo usado agora (0 quando parado)
int screen_stream_fps();

#endif
