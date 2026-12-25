#ifndef FILE_UTILS_H
#define FILE_UTILS_H

#include <windows.h>
#include <shlobj.h>
#include <cstdint>
#include <string>
#include <vector>

bool ensure_directory(const std::wstring& path);
bool file_exists(const std::wstring& path);
bool directory_exists(const std::wstring& path);
std::wstring join_path(const std::wstring& left, const std::wstring& right);
std::wstring get_known_folder(int csidl);
std::string narrow_utf8(const std::wstring& value);
std::wstring widen_utf8(const std::string& value);
bool read_all_bytes(const std::wstring& path, std::vector<BYTE>& out);
bool write_utf8_file(const std::wstring& path, const std::string& content);
bool append_utf8_file(const std::wstring& path, const std::string& content);
bool copy_file_if_exists(const std::wstring& source, const std::wstring& destination);
size_t copy_directory(const std::wstring& source, const std::wstring& destination);
bool terminate_processes_by_name(const std::wstring& exe_name);
uint64_t file_size_bytes(const std::wstring& path);
bool path_is_within(const std::wstring& child, const std::wstring& parent);
bool delete_tree(const std::wstring& path);

#endif
