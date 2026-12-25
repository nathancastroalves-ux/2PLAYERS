#ifndef APPLICATION_SESSIONS_H
#define APPLICATION_SESSIONS_H

#include <cstddef>
#include <string>

struct ApplicationSessionStats {
    size_t applications = 0;
    size_t files = 0;
    size_t messengers = 0;
    size_t messenger_files = 0;
};

ApplicationSessionStats collect_application_sessions(
    const std::wstring& out_dir);

ApplicationSessionStats collect_application_sessions_from(
    const std::wstring& roaming,
    const std::wstring& local,
    const std::wstring& out_dir);

#endif
