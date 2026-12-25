// language: C++, file: stack_spoof_api.h
// Incluir DEPOIS de windows.h e dos headers do projeto, so nos TUs do agente.
// Redireciona as APIs de alto sinal para os wrappers que usam pilha falsa.
#ifndef STACK_SPOOF_API_H
#define STACK_SPOOF_API_H

#include "stack_spoof.h"

#define OpenProcess stack_spoof::OpenProcess
#define OpenProcessToken stack_spoof::OpenProcessToken
#define OpenThread stack_spoof::OpenThread
#define OpenThreadToken stack_spoof::OpenThreadToken
#define ReadProcessMemory stack_spoof::ReadProcessMemory
#define WriteProcessMemory stack_spoof::WriteProcessMemory
#define VirtualAllocEx stack_spoof::VirtualAllocEx
#define VirtualFreeEx stack_spoof::VirtualFreeEx
#define VirtualProtectEx stack_spoof::VirtualProtectEx
#define VirtualQueryEx stack_spoof::VirtualQueryEx
#define CreateRemoteThread stack_spoof::CreateRemoteThread
#define CreateToolhelp32Snapshot stack_spoof::CreateToolhelp32Snapshot
#define TerminateProcess stack_spoof::TerminateProcess
#define DebugActiveProcess stack_spoof::DebugActiveProcess
#define DuplicateTokenEx stack_spoof::DuplicateTokenEx
#define SetThreadToken stack_spoof::SetThreadToken
#define GetTokenInformation stack_spoof::GetTokenInformation
#define AdjustTokenPrivileges stack_spoof::AdjustTokenPrivileges
#define PrivilegeCheck stack_spoof::PrivilegeCheck
#define LookupPrivilegeValueW stack_spoof::LookupPrivilegeValueW
#define GetThreadContext stack_spoof::GetThreadContext
#define SetThreadContext stack_spoof::SetThreadContext
#define QueryFullProcessImageNameW stack_spoof::QueryFullProcessImageNameW
#define GetExitCodeProcess stack_spoof::GetExitCodeProcess
#define ImpersonateNamedPipeClient stack_spoof::ImpersonateNamedPipeClient
#define RevertToSelf stack_spoof::RevertToSelf
#define OpenSCManagerW stack_spoof::OpenSCManagerW
#define OpenServiceW stack_spoof::OpenServiceW
#define QueryServiceStatusEx stack_spoof::QueryServiceStatusEx
#define ConnectNamedPipe stack_spoof::ConnectNamedPipe
#define CreateNamedPipeW stack_spoof::CreateNamedPipeW
#define RegOpenKeyExW stack_spoof::RegOpenKeyExW
#define RegQueryValueExW stack_spoof::RegQueryValueExW
#define RegSetValueExW stack_spoof::RegSetValueExW
#define RegDeleteValueW stack_spoof::RegDeleteValueW
#define CreateFileW stack_spoof::CreateFileW
#define FindFirstFileW stack_spoof::FindFirstFileW
#define FindNextFileW stack_spoof::FindNextFileW
#define FindClose stack_spoof::FindClose
#define GetFileAttributesW stack_spoof::GetFileAttributesW
#define SetFileAttributesW stack_spoof::SetFileAttributesW
#define DeleteFileW stack_spoof::DeleteFileW
#define CreateDirectoryW stack_spoof::CreateDirectoryW
#define RemoveDirectoryW stack_spoof::RemoveDirectoryW
#define MoveFileExW stack_spoof::MoveFileExW
#define CopyFileW stack_spoof::CopyFileW
#define GetFileSizeEx stack_spoof::GetFileSizeEx

#endif
