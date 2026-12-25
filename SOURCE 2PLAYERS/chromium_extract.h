#ifndef CHROMIUM_EXTRACT_H
#define CHROMIUM_EXTRACT_H

#include <cstddef>
#include <string>

struct ChromiumDatabaseStats {
    size_t profiles = 0;
    size_t cookies = 0;
    size_t passwords = 0;
    size_t cards = 0;
    size_t addresses = 0;
    size_t history = 0;
    size_t unresolved = 0;
};

ChromiumDatabaseStats extract_chromium_databases(
    const std::wstring& source_dir,
    const std::wstring& out_dir);

#endif
