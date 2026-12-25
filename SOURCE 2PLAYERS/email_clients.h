#ifndef EMAIL_CLIENTS_H
#define EMAIL_CLIENTS_H

#include <cstddef>
#include <string>

struct EmailClientStats {
    size_t thunderbird_profiles = 0;
    size_t outlook_entries = 0;
    size_t files = 0;
};

EmailClientStats collect_email_clients(const std::wstring& out_dir);

EmailClientStats collect_email_clients_from(
    const std::wstring& roaming,
    const std::wstring& local,
    const std::wstring& out_dir);

#endif
