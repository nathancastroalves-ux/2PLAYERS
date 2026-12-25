#include "system_info.h"
#include "file_utils.h"

#include <windows.h>
#include <tlhelp32.h>

#include <cwchar>
#include <sstream>
#include <string>
#include <iterator>
#include <vector>

namespace {

std::string wide_text(const std::wstring& value) {
    return narrow_utf8(value);
}

std::string architecture_name(WORD architecture) {
    switch (architecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: return "x64";
        case PROCESSOR_ARCHITECTURE_ARM64: return "ARM64";
        case PROCESSOR_ARCHITECTURE_INTEL: return "x86";
        default: return "unknown";
    }
}

std::string drive_type_name(UINT type) {
    switch (type) {
        case DRIVE_FIXED: return "fixed";
        case DRIVE_REMOVABLE: return "removable";
        case DRIVE_REMOTE: return "remote";
        case DRIVE_CDROM: return "cdrom";
        case DRIVE_RAMDISK: return "ramdisk";
        default: return "other";
    }
}

}  // namespace

SystemInventoryStats collect_system_inventory(
    const std::wstring& out_dir) {
    SystemInventoryStats stats;
    const std::wstring system_dir = join_path(out_dir, L"system");
    if (!ensure_directory(system_dir)) return stats;

    std::ostringstream summary;
    wchar_t computer[256] = {};
    DWORD computer_length = std::size(computer);
    if (GetComputerNameW(computer, &computer_length)) {
        summary << "computer=" << wide_text(computer) << "\r\n";
    }

    wchar_t user[256] = {};
    DWORD user_length = std::size(user);
    if (GetUserNameW(user, &user_length)) {
        summary << "user=" << wide_text(user) << "\r\n";
    }

    OSVERSIONINFOW version = {};
    version.dwOSVersionInfoSize = sizeof(version);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
    const auto rtl_get_version = reinterpret_cast<RtlGetVersionFn>(
        ntdll ? GetProcAddress(ntdll, "RtlGetVersion") : nullptr);
    if (rtl_get_version && rtl_get_version(&version) == 0) {
        summary << "windows=" << version.dwMajorVersion << "."
                << version.dwMinorVersion << "." << version.dwBuildNumber
                << "\r\n";
    }

    SYSTEM_INFO native = {};
    GetNativeSystemInfo(&native);
    summary << "architecture="
            << architecture_name(native.wProcessorArchitecture)
            << "\r\n";
    summary << "processors=" << native.dwNumberOfProcessors << "\r\n";

    MEMORYSTATUSEX memory = {};
    memory.dwLength = sizeof(memory);
    if (GlobalMemoryStatusEx(&memory)) {
        summary << "memory_total_mb="
                << memory.ullTotalPhys / (1024 * 1024) << "\r\n";
        summary << "memory_available_mb="
                << memory.ullAvailPhys / (1024 * 1024) << "\r\n";
    }

    summary << "uptime_minutes=" << GetTickCount64() / 60000 << "\r\n";
    summary << "screen=" << GetSystemMetrics(SM_CXSCREEN) << "x"
            << GetSystemMetrics(SM_CYSCREEN) << "\r\n";
    summary << "virtual_screen=" << GetSystemMetrics(SM_CXVIRTUALSCREEN)
            << "x" << GetSystemMetrics(SM_CYVIRTUALSCREEN) << "\r\n";

    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION elevation = {};
        DWORD returned = 0;
        if (GetTokenInformation(token, TokenElevation, &elevation,
                                sizeof(elevation), &returned)) {
            summary << "elevated=" << (elevation.TokenIsElevated ? 1 : 0)
                    << "\r\n";
        }
        CloseHandle(token);
    }

    wchar_t locale[LOCALE_NAME_MAX_LENGTH] = {};
    if (GetUserDefaultLocaleName(locale, std::size(locale))) {
        summary << "locale=" << wide_text(locale) << "\r\n";
    }

    write_utf8_file(join_path(system_dir, L"system_info.txt"),
                    summary.str());

    std::ostringstream processes;
    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    HANDLE snapshot =
        CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot != INVALID_HANDLE_VALUE) {
        if (Process32FirstW(snapshot, &entry)) {
            do {
                processes << entry.th32ProcessID << "\t"
                          << entry.th32ParentProcessID << "\t"
                          << entry.cntThreads << "\t"
                          << wide_text(entry.szExeFile) << "\r\n";
                ++stats.processes;
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
    }
    write_utf8_file(join_path(system_dir, L"processes.txt"),
                    processes.str());

    std::ostringstream drives;
    const DWORD required = GetLogicalDriveStringsW(0, nullptr);
    if (required > 0) {
        std::vector<wchar_t> buffer(required + 1);
        if (GetLogicalDriveStringsW(required, buffer.data())) {
            for (const wchar_t* drive = buffer.data(); *drive;
                 drive += wcslen(drive) + 1) {
                ULARGE_INTEGER available = {};
                ULARGE_INTEGER total = {};
                GetDiskFreeSpaceExW(drive, &available, &total, nullptr);
                drives << wide_text(drive) << "\t"
                       << drive_type_name(GetDriveTypeW(drive)) << "\t"
                       << total.QuadPart / (1024 * 1024 * 1024) << "GB\t"
                       << available.QuadPart / (1024 * 1024 * 1024)
                       << "GB free\r\n";
                ++stats.drives;
            }
        }
    }
    write_utf8_file(join_path(system_dir, L"drives.txt"), drives.str());
    return stats;
}
