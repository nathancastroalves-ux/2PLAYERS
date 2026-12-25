#include "machine_identity.h"
#include "file_utils.h"

#include <windows.h>
#include <sddl.h>

#include <cstdio>
#include <iterator>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::wstring registry_string(HKEY root, const wchar_t* subkey,
                             const wchar_t* value) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY,
                      &key) != ERROR_SUCCESS) {
        return {};
    }

    wchar_t buffer[32768] = {};
    DWORD bytes = sizeof(buffer) - sizeof(wchar_t);
    DWORD type = 0;
    const LONG result =
        RegQueryValueExW(key, value, nullptr, &type,
                         reinterpret_cast<BYTE*>(buffer), &bytes);
    RegCloseKey(key);
    if (result != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ)) {
        return {};
    }
    buffer[bytes / sizeof(wchar_t)] = L'\0';
    return buffer;
}

std::wstring computer_sid() {
    wchar_t computer[256] = {};
    DWORD computer_length = std::size(computer);
    if (!GetComputerNameW(computer, &computer_length)) return {};

    DWORD sid_size = 0;
    DWORD domain_size = 0;
    SID_NAME_USE use = SidTypeUnknown;
    LookupAccountNameW(nullptr, computer, nullptr, &sid_size, nullptr,
                       &domain_size, &use);
    if (sid_size == 0) return {};

    std::vector<BYTE> sid(sid_size);
    std::vector<wchar_t> domain(domain_size + 1);
    if (!LookupAccountNameW(nullptr, computer, sid.data(), &sid_size,
                            domain.data(), &domain_size, &use)) {
        return {};
    }

    wchar_t* text = nullptr;
    if (!ConvertSidToStringSidW(
            reinterpret_cast<PSID>(sid.data()), &text)) {
        return {};
    }
    std::wstring result(text);
    LocalFree(text);
    return result;
}

}  // namespace

bool collect_machine_identity(const std::wstring& out_dir) {
    const std::wstring system_dir = join_path(out_dir, L"system");
    if (!ensure_directory(system_dir)) return false;

    std::ostringstream output;
    const std::wstring machine_guid = registry_string(
        HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography",
        L"MachineGuid");
    if (!machine_guid.empty()) {
        output << "machine_guid=" << narrow_utf8(machine_guid) << "\r\n";
    }

    wchar_t computer[256] = {};
    DWORD computer_length = std::size(computer);
    if (GetComputerNameW(computer, &computer_length)) {
        output << "computer_name=" << narrow_utf8(computer) << "\r\n";
    }

    wchar_t domain[256] = {};
    DWORD domain_length = std::size(domain);
    if (GetComputerNameExW(ComputerNameDnsDomain, domain,
                           &domain_length)) {
        output << "dns_domain=" << narrow_utf8(domain) << "\r\n";
    }
    domain_length = std::size(domain);
    if (GetComputerNameExW(ComputerNamePhysicalDnsDomain, domain,
                           &domain_length)) {
        output << "physical_dns_domain=" << narrow_utf8(domain)
               << "\r\n";
    }

    const std::wstring sid = computer_sid();
    if (!sid.empty()) {
        output << "computer_sid=" << narrow_utf8(sid) << "\r\n";
    }

    wchar_t windows_dir[MAX_PATH] = {};
    if (GetWindowsDirectoryW(windows_dir, std::size(windows_dir))) {
        std::wstring system_drive(windows_dir, 3);
        DWORD serial = 0;
        wchar_t volume_name[MAX_PATH] = {};
        wchar_t file_system[MAX_PATH] = {};
        if (GetVolumeInformationW(
                system_drive.c_str(), volume_name, std::size(volume_name),
                &serial, nullptr, nullptr, file_system,
                std::size(file_system))) {
            char serial_text[16] = {};
            sprintf(serial_text, "%08lX",
                    static_cast<unsigned long>(serial));
            output << "system_drive=" << narrow_utf8(system_drive)
                   << "\r\n";
            output << "volume_serial=" << serial_text << "\r\n";
            output << "file_system=" << narrow_utf8(file_system)
                   << "\r\n";
        }
    }

    const wchar_t* product_params[] = {
        L"ProductName", L"DisplayVersion", L"CurrentBuild",
        L"UBR", L"InstallationType", L"RegisteredOwner",
        L"RegisteredOrganization", L"BuildLabEx"
    };
    const char* output_names[] = {
        "windows_product", "windows_display_version", "windows_build",
        "windows_ubr", "installation_type", "registered_owner",
        "registered_organization", "build_lab"
    };
    for (size_t i = 0; i < std::size(product_params); ++i) {
        const std::wstring value = registry_string(
            HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
            product_params[i]);
        if (!value.empty()) {
            output << output_names[i] << "=" << narrow_utf8(value)
                   << "\r\n";
        }
    }

    const wchar_t* bios_values[] = {
        L"BIOSVendor", L"BIOSVersion", L"BIOSReleaseDate",
        L"SystemManufacturer", L"SystemProductName", L"SystemVersion",
        L"BaseBoardManufacturer", L"BaseBoardProduct"
    };
    const char* bios_names[] = {
        "bios_vendor", "bios_version", "bios_date", "system_manufacturer",
        "system_product", "system_version", "baseboard_manufacturer",
        "baseboard_product"
    };
    for (size_t i = 0; i < std::size(bios_values); ++i) {
        const std::wstring value = registry_string(
            HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS",
            bios_values[i]);
        if (!value.empty()) {
            output << bios_names[i] << "=" << narrow_utf8(value)
                   << "\r\n";
        }
    }

    return write_utf8_file(
        join_path(system_dir, L"machine_identity.txt"), output.str());
}
