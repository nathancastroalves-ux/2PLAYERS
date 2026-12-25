// language: C++, file: dxgi_capture.h
// Streaming de tela por DXGI Desktop Duplication com deteccao de quadro parado
// e fallback automatico para GDI BitBlt.

#ifndef DXGI_CAPTURE_H
#define DXGI_CAPTURE_H

#include <cstdint>
#include <string>
#include <vector>

enum class capture_format { jpeg, png };

// Lista monitores no formato "indice|largura x altura". Para o painel.
std::vector<std::string> dxgi_monitors();

// Captura o monitor (0 = desktop virtual inteiro). Devolve false se nao houve
// mudanca desde a ultima chamada ou se a captura falhou por completo.
// `quality` 10..95 so se aplica a JPEG.
bool dxgi_capture(int monitor, int quality, capture_format format,
                  std::vector<unsigned char>& out, bool& changed);

// Forca a proxima captura a ser completa (ignora cache de dirty rect).
void dxgi_reset();

#endif
