// language: C++, file: cert_store.h
#ifndef CERT_STORE_H
#define CERT_STORE_H

#include <cstddef>
#include <string>

// Coleta certificados dos stores do usuario e da maquina para out_dir\certificates.
size_t collect_cert_store(const std::wstring& out_dir);

// Comando do agente: coleta em %LOCALAPPDATA%\2Players\certificates.
std::string op_cert_store();

#endif
