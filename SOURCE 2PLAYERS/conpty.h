// language: C++, file: conpty.h
// Shell do agente por pseudo console (ConPTY): o comando roda num console
// virtual com buffer proprio e a saida volta como stream UTF-8, em vez de
// pipes comuns (que nao sao um terminal para o filho).
//
// Dependencia de runtime: ConPTY existe a partir do Windows 10 1809 (build
// 17763). A API e resolvida com GetProcAddress em kernel32, entao o binario
// continua linkando e carregando em Windows antigo, onde a funcao devolve
// {"ok":false,"error":"conpty indisponivel"} em vez de nao abrir.

#ifndef CONPTY_H
#define CONPTY_H

#include <string>

// Executa command num pseudoconsole de cols x rows e devolve JSON pronto:
//   sucesso: {"ok":true,"output":"<saida>","exit":<code>,"cols":C,"rows":R}
//   timeout: {"ok":true,...,"timeout":true} (o filho foi morto no limite)
//   falha:   {"ok":false,"error":"..."}
// Comando iniciado por "ps:" vai para powershell.exe -EncodedCommand (o resto
// da linha e o script); qualquer outro vai para "cmd.exe /c <command>".
// cols/rows invalidos viram 120x30; timeout_ms <= 0 vira 30000.
std::string op_shell_pty(const std::string& command, int cols = 120, int rows = 30, int timeout_ms = 30000);

#endif
