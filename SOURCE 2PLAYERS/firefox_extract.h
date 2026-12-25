#ifndef FIREFOX_EXTRACT_H
#define FIREFOX_EXTRACT_H

#include <cstddef>
#include <string>

struct FirefoxDatabaseStats {
    size_t profiles = 0;
    size_t cookies = 0;
    size_t history = 0;
    size_t bookmarks = 0;
};

FirefoxDatabaseStats extract_firefox_databases(
    const std::wstring& source_dir,
    const std::wstring& out_dir);

#endif
