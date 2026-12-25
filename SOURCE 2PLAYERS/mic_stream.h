// language: C++, file: mic_stream.h
// Captura continua de microfone por WASAPI, em memoria, sem arquivo em disco.
// O painel puxa pedacos e toca em sequencia: isso e o tempo real.

#ifndef MIC_STREAM_H
#define MIC_STREAM_H

#include <cstdint>
#include <vector>

// Liga a captura. sample_rate/channels descrevem o que drain() devolve.
bool mic_stream_start(int* sample_rate);
void mic_stream_stop();
bool mic_stream_running();

// PCM float32 mono desde a ultima chamada. Buffer limitado a ~6s.
std::vector<float> mic_stream_drain();

// Taxa efetiva depois do downmix/decimacao.
int mic_stream_rate();

#endif
