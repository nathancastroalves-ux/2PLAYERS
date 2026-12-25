#ifndef KEYLOGGER_H
#define KEYLOGGER_H

#include <cstddef>
#include <string>

std::wstring keylog_directory();
bool start_keylog_process(const std::wstring& executable_path,
                          const wchar_t* arguments = nullptr);
int run_keylogger_service();
bool stop_keylogger_service();

size_t collect_keylogs(const std::wstring& out_dir);
size_t collect_keylogs_from(const std::wstring& source_dir,
                            const std::wstring& out_dir);

#endif
