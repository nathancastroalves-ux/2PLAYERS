// language: C++, file: stack_spoof.h, target: Windows x64
// Call-stack spoofing (Moonwalk++/SilentMoonwalk lineage; base port of
// vmptrst/spoof_call, BSD-3-Clause). Chama APIs sensiveis com uma pilha
// sintetica de modulos legitimos; o chamador original nao aparece no walk.
#ifndef STACK_SPOOF_H
#define STACK_SPOOF_H

#include <windows.h>
#include <cstddef>
#include <cstdint>

namespace stack_spoof {

// Chama `target` com a pilha falsa (ate 8 argumentos inteiros/ponteiros).
// Use os wrappers abaixo em codigo normal; `call` existe para testes e APIs
// fora da lista.
uintptr_t call(uintptr_t target, const uintptr_t* args, size_t argc);
bool ready();

// Processos, threads, memoria e tokens.
HANDLE WINAPI OpenProcess(DWORD desired_access, BOOL inherit, DWORD pid);
BOOL WINAPI OpenProcessToken(HANDLE process, DWORD desired_access, PHANDLE token);
HANDLE WINAPI OpenThread(DWORD desired_access, BOOL inherit, DWORD thread_id);
BOOL WINAPI OpenThreadToken(HANDLE thread, DWORD desired_access, BOOL open_as_self,
                            PHANDLE token);
BOOL WINAPI ReadProcessMemory(HANDLE process, LPCVOID base, LPVOID buffer,
                              SIZE_T size, SIZE_T* read);
BOOL WINAPI WriteProcessMemory(HANDLE process, LPVOID base, LPCVOID buffer,
                               SIZE_T size, SIZE_T* written);
LPVOID WINAPI VirtualAllocEx(HANDLE process, LPVOID address, SIZE_T size,
                             DWORD allocation_type, DWORD protect);
BOOL WINAPI VirtualFreeEx(HANDLE process, LPVOID address, SIZE_T size,
                          DWORD free_type);
BOOL WINAPI VirtualProtectEx(HANDLE process, LPVOID address, SIZE_T size,
                             DWORD new_protect, PDWORD old_protect);
SIZE_T WINAPI VirtualQueryEx(HANDLE process, LPCVOID address,
                             PMEMORY_BASIC_INFORMATION info, SIZE_T length);
HANDLE WINAPI CreateRemoteThread(HANDLE process, LPSECURITY_ATTRIBUTES sa,
                                 SIZE_T stack_size, LPTHREAD_START_ROUTINE start,
                                 LPVOID parameter, DWORD flags,
                                 LPDWORD thread_id);
HANDLE WINAPI CreateToolhelp32Snapshot(DWORD flags, DWORD pid);
BOOL WINAPI TerminateProcess(HANDLE process, UINT exit_code);
BOOL WINAPI DebugActiveProcess(DWORD pid);
BOOL WINAPI DuplicateTokenEx(HANDLE existing, DWORD desired_access,
                             LPSECURITY_ATTRIBUTES sa,
                             SECURITY_IMPERSONATION_LEVEL level, TOKEN_TYPE type,
                             PHANDLE new_token);
BOOL WINAPI SetThreadToken(PHANDLE thread, HANDLE token);
BOOL WINAPI GetTokenInformation(HANDLE token,
                                TOKEN_INFORMATION_CLASS info_class, LPVOID info,
                                DWORD info_length, PDWORD return_length);
BOOL WINAPI AdjustTokenPrivileges(HANDLE token, BOOL disable_all,
                                  PTOKEN_PRIVILEGES new_state, DWORD buffer_length,
                                  PTOKEN_PRIVILEGES previous_state,
                                  PDWORD return_length);
BOOL WINAPI PrivilegeCheck(HANDLE token, PPRIVILEGE_SET required, PBOOL result);
BOOL WINAPI LookupPrivilegeValueW(LPCWSTR system_name, LPCWSTR name, PLUID luid);
BOOL WINAPI GetThreadContext(HANDLE thread, LPCONTEXT context);
BOOL WINAPI SetThreadContext(HANDLE thread, const CONTEXT* context);
BOOL WINAPI QueryFullProcessImageNameW(HANDLE process, DWORD flags,
                                       LPWSTR name, PDWORD size);
BOOL WINAPI GetExitCodeProcess(HANDLE process, LPDWORD exit_code);
BOOL WINAPI ImpersonateNamedPipeClient(HANDLE pipe);
BOOL WINAPI RevertToSelf(void);

// Servicos e pipes.
SC_HANDLE WINAPI OpenSCManagerW(LPCWSTR machine, LPCWSTR database, DWORD access);
SC_HANDLE WINAPI OpenServiceW(SC_HANDLE manager, LPCWSTR name, DWORD access);
BOOL WINAPI QueryServiceStatusEx(SC_HANDLE service, SC_STATUS_TYPE info_level,
                                 LPBYTE buffer, DWORD size, LPDWORD needed);
BOOL WINAPI ConnectNamedPipe(HANDLE pipe, LPOVERLAPPED overlapped);
HANDLE WINAPI CreateNamedPipeW(LPCWSTR name, DWORD open_mode, DWORD pipe_mode,
                               DWORD max_instances, DWORD out_buffer,
                               DWORD in_buffer, DWORD timeout,
                               LPSECURITY_ATTRIBUTES sa);

// Registro.
LSTATUS WINAPI RegOpenKeyExW(HKEY key, LPCWSTR subkey, DWORD options, REGSAM sam,
                             PHKEY result);
LSTATUS WINAPI RegQueryValueExW(HKEY key, LPCWSTR value, LPDWORD reserved,
                                LPDWORD type, LPBYTE data, LPDWORD data_length);
LSTATUS WINAPI RegSetValueExW(HKEY key, LPCWSTR value, DWORD reserved, DWORD type,
                              const BYTE* data, DWORD data_length);
LSTATUS WINAPI RegDeleteValueW(HKEY key, LPCWSTR value);

// Arquivos (abertura/enumeracao; leitura/escrita ficam de fora por frequencia).
HANDLE WINAPI CreateFileW(LPCWSTR file, DWORD access, DWORD share,
                          LPSECURITY_ATTRIBUTES sa, DWORD creation, DWORD flags,
                          HANDLE template_file);
HANDLE WINAPI FindFirstFileW(LPCWSTR pattern, LPWIN32_FIND_DATAW data);
BOOL WINAPI FindNextFileW(HANDLE find, LPWIN32_FIND_DATAW data);
BOOL WINAPI FindClose(HANDLE find);
DWORD WINAPI GetFileAttributesW(LPCWSTR file);
BOOL WINAPI SetFileAttributesW(LPCWSTR file, DWORD attributes);
BOOL WINAPI DeleteFileW(LPCWSTR file);
BOOL WINAPI CreateDirectoryW(LPCWSTR path, LPSECURITY_ATTRIBUTES sa);
BOOL WINAPI RemoveDirectoryW(LPCWSTR path);
BOOL WINAPI MoveFileExW(LPCWSTR existing, LPCWSTR new_name, DWORD flags);
BOOL WINAPI CopyFileW(LPCWSTR existing, LPCWSTR new_name, BOOL fail_if_exists);
BOOL WINAPI GetFileSizeEx(HANDLE file, PLARGE_INTEGER size);

}  // namespace stack_spoof

#endif
