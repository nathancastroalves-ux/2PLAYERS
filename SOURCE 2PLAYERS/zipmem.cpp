#include "zipmem.h"
#include "file_utils.h"
#include <windows.h>
#include <string>

static bool run_tar(const std::wstring& arguments,
                    const std::wstring& zipPath) {
    DeleteFileW(zipPath.c_str());
    wchar_t systemDir[MAX_PATH] = {};
    if (!GetSystemDirectoryW(systemDir, MAX_PATH)) return false;
    const std::wstring tarPath =
        std::wstring(systemDir) + L"\\tar.exe";
    std::wstring cmd = L"\"" + tarPath + L"\" " + arguments;
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(tarPath.c_str(), cmd.data(), NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        return false;
    }

    const DWORD wait = WaitForSingleObject(pi.hProcess, 180000);
    if (wait == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, ERROR_TIMEOUT);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    DWORD exitCode = 1;
    if (wait == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exitCode);
    }
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (wait != WAIT_OBJECT_0 || exitCode != 0) {
        DeleteFileW(zipPath.c_str());
        return false;
    }

    WIN32_FILE_ATTRIBUTE_DATA attributes = {};
    if (!GetFileAttributesExW(zipPath.c_str(), GetFileExInfoStandard,
                              &attributes)) {
        return false;
    }
    if (attributes.nFileSizeHigh == 0 && attributes.nFileSizeLow == 0) {
        DeleteFileW(zipPath.c_str());
        return false;
    }
    return true;
}

bool create_zip(const std::wstring& folderPath, const std::wstring& zipPath) {
    WIN32_FIND_DATAW data = {};
    HANDLE find = FindFirstFileW(join_path(folderPath, L"*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return false;

    std::wstring arguments =
        L"-a -c -f \"" + zipPath + L"\" -C \"" + folderPath + L"\"";
    bool found = false;
    do {
        if (wcscmp(data.cFileName, L".") == 0 ||
            wcscmp(data.cFileName, L"..") == 0) {
            continue;
        }
        arguments += L" \"" + std::wstring(data.cFileName) + L"\"";
        found = true;
    } while (FindNextFileW(find, &data));
    FindClose(find);
    if (!found) return false;
    return run_tar(arguments, zipPath);
}

bool create_zip_path(const std::wstring& sourcePath,
                     const std::wstring& zipPath) {
    const size_t separator = sourcePath.find_last_of(L"\\/");
    if (separator == std::wstring::npos) return false;
    const std::wstring parent = sourcePath.substr(0, separator);
    const std::wstring name = sourcePath.substr(separator + 1);
    return run_tar(
        L"-a -c -f \"" + zipPath + L"\" -C \"" + parent + L"\" \"" +
            name + L"\"",
        zipPath);
}
