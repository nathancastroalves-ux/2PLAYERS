#ifndef STEAM_H
#define STEAM_H

#include <string>

bool grab_steam(const std::wstring& out_dir);
bool capture_steam_root(const std::wstring& root,
                        const std::wstring& destination);

#endif
