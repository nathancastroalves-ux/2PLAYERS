#ifndef BROWSERS_H
#define BROWSERS_H

#include <windows.h>
#include <string>

void copy_full_browser_profile(const std::wstring& name, const std::wstring& userDataPath, const std::wstring& outDir);
size_t grab_firefox(const std::wstring& outDir, size_t* copied_files = nullptr);
size_t grab_chromium_profiles(const std::wstring& outDir);
size_t extract_firefox_passwords(const std::wstring& profile_path,
                                 const std::wstring& out_dir);

#endif
