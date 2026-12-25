// language: C++, file: chrome_cdp.h
// Cookies do Chrome (v10 e v20) pela rota que o proprio navegador decifra:
// CDP. O Chrome sobe com --remote-debugging-port=0, escreve a porta em
// DevToolsActivePort, e Storage.getCookies devolve os valores em texto claro.
//
// Nao depende de DPAPI, da chave app-bound nem da versao do esquema de
// cifragem: quem decifra e o Chrome, com a identidade dele.

#ifndef CHROME_CDP_H
#define CHROME_CDP_H

#include <string>

// Devolve JSON: {"ok":true,XOBF("cookies"):[{"domain":..,"name":..,"value":..,
// "path":..,"expires":..,"secure":bool,"http_only":bool}],"total":N}
// ou {"ok":false,"error":"..."}.
std::string chrome_cookies_via_cdp(int timeout_ms = 30000);

// Browser scripting via CDP (Edge/Chrome). Sobe uma instancia headless com
// perfil temporario, navega, avalia JavaScript e devolve o JSON do Runtime.evaluate.
std::string browser_script_via_cdp(const std::string& url,
                                   const std::string& script,
                                   int timeout_ms = 30000);

#endif
