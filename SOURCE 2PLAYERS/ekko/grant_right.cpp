// language: C++, file: grant_right.cpp, target: Windows x64, MinGW g++ 16
// Concede um privilegio (ex.: SeImpersonatePrivilege) a uma conta local.
#include <windows.h>
#include <ntsecapi.h>

#include <cstdio>

int main(int argc, char** argv) {
    if (argc < 3) {
        std::printf("uso: grant_right <conta> <privilegio>\n");
        return 1;
    }
    wchar_t conta[256] = {};
    wchar_t privilegio[128] = {};
    MultiByteToWideChar(CP_ACP, 0, argv[1], -1, conta, 256);
    MultiByteToWideChar(CP_ACP, 0, argv[2], -1, privilegio, 128);

    PSID sid = nullptr;
    DWORD tam_sid = 0, tam_dom = 0;
    SID_NAME_USE tipo{};
    wchar_t dominio[256] = {};
    LookupAccountNameW(nullptr, conta, nullptr, &tam_sid, dominio, &tam_dom, &tipo);
    sid = static_cast<PSID>(LocalAlloc(LMEM_FIXED, tam_sid));
    if (!sid || !LookupAccountNameW(nullptr, conta, sid, &tam_sid, dominio, &tam_dom,
                                    &tipo)) {
        std::printf("conta nao encontrada (%lu)\n", GetLastError());
        return 2;
    }

    LSA_OBJECT_ATTRIBUTES oa{};
    oa.Length = sizeof(oa);
    LSA_HANDLE politica = nullptr;
    if (LsaOpenPolicy(nullptr, &oa, POLICY_ALL_ACCESS, &politica) != 0) {
        std::printf("LsaOpenPolicy falhou\n");
        return 3;
    }
    LSA_UNICODE_STRING direito{};
    direito.Buffer = privilegio;
    direito.Length = static_cast<USHORT>(wcslen(privilegio) * sizeof(wchar_t));
    direito.MaximumLength = direito.Length + sizeof(wchar_t);
    const NTSTATUS st = LsaAddAccountRights(politica, sid, &direito, 1);
    LsaClose(politica);
    LocalFree(sid);
    std::printf("{\"ok\":%s,\"status\":\"0x%08lx\"}\n", st == 0 ? "true" : "false",
                static_cast<unsigned long>(st));
    return st == 0 ? 0 : 4;
}
