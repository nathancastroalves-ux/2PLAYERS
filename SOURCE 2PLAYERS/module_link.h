// language: C++, file: module_link.h
#ifndef MODULE_LINK_H
#define MODULE_LINK_H

#include <cstddef>

// Liga uma imagem mapeada manualmente na lista de modulos do PEB (Ldr), para
// que RtlPcToFileHeader/stack walks a enxerguem como modulo carregado
// (frames de chamador com backer). Nao substitui LoadLibrary: nao copia
// secoes, apenas registra a imagem que ja esta na memoria.
bool link_module_into_peb(void* base, size_t size, const wchar_t* nome);

// Insere a imagem na arvore LdrpModuleBaseAddressIndex (indice por endereco).
// RtlPcToFileHeader/RtlLookupFunctionEntry consultam essa arvore; sem ela a
// imagem so aparece nas listas do PEB e continua sem backer de modulo.
bool link_module_into_index(void* base, size_t size, const wchar_t* nome);

// Registra a imagem na LdrpInvertedFunctionTables (ntdll .mrdata): tabela
// {Count, MaxCount=0x200, flags} + entradas de 24 bytes ordenadas por base.
// RtlPcToFileHeader consulta essa tabela; RtlAddFunctionTable e o outro layer.
bool register_inverted_function_table(void* base, size_t size, const wchar_t* nome);

#endif
