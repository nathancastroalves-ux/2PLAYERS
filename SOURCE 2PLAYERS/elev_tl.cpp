#include <windows.h>
#include <objbase.h>
#include <oaidl.h>
#include <cstdio>

static const GUID LIBID_Elevator =
    {0x1BF5208B, 0x295F, 0x4992, {0xB5, 0xF4, 0x3A, 0x9B, 0xB6, 0x49, 0x48, 0x38}};
static const GUID IID_Elevator =
    {0x1BF5208B, 0x295F, 0x4992, {0xB5, 0xF4, 0x3A, 0x9B, 0xB6, 0x49, 0x48, 0x38}};

static const char* tipo_vt(VARTYPE vt) {
    switch (vt) {
        case VT_BSTR: return "BSTR";
        case VT_PTR: return "PTR";
        case VT_UI4: return "UI4";
        case VT_I4: return "I4";
        case VT_HRESULT: return "HRESULT";
        case VT_VOID: return "void";
        case VT_BOOL: return "BOOL";
        default: return "?";
    }
}

int main() {
    FILE* f = std::fopen("elev_typelib.txt", "w");
    if (!f) return 1;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    ITypeLib* lib = nullptr;
    HRESULT hr = LoadRegTypeLib(LIBID_Elevator, 1, 0, 0, &lib);
    if (FAILED(hr)) {
        hr = LoadRegTypeLib(LIBID_Elevator, 1, 0, LANG_NEUTRAL, &lib);
    }
    std::fprintf(f, "LoadRegTypeLib=0x%08lx lib=%p\n", (unsigned long)hr, (void*)lib);
    if (lib) {
        const UINT n = lib->GetTypeInfoCount();
        std::fprintf(f, "tipos na lib: %u\n", n);
        for (UINT i = 0; i < n; ++i) {
            ITypeInfo* ti = nullptr;
            if (FAILED(lib->GetTypeInfo(i, &ti)) || !ti) continue;
            TYPEATTR* ta = nullptr;
            if (SUCCEEDED(ti->GetTypeAttr(&ta)) && ta) {
                BSTR nome = nullptr;
                lib->GetDocumentation(i, &nome, nullptr, nullptr, nullptr);
                std::fprintf(f, "\n[%u] %ls  cFuncs=%u cVars=%u\n", i,
                             nome ? nome : L"?", ta->cFuncs, ta->cVars);
                for (WORD k = 0; k < ta->cFuncs; ++k) {
                    FUNCDESC* fd = nullptr;
                    if (FAILED(ti->GetFuncDesc(k, &fd)) || !fd) continue;
                    BSTR fn = nullptr;
                    ti->GetDocumentation(fd->memid, &fn, nullptr, nullptr, nullptr);
                    std::fprintf(f, "    slot=%u memid=%-4ld %-28ls ret=%s params=%d",
                                 k, (long)fd->memid, fn ? fn : L"?",
                                 tipo_vt(fd->elemdescFunc.tdesc.vt), fd->cParams);
                    for (int p = 0; p < fd->cParams; ++p) {
                        std::fprintf(f, " [%s]", tipo_vt(fd->lprgelemdescParam[p].tdesc.vt));
                    }
                    std::fprintf(f, "\n");
                    if (fn) SysFreeString(fn);
                    ti->ReleaseFuncDesc(fd);
                }
                if (nome) SysFreeString(nome);
                ti->ReleaseTypeAttr(ta);
            }
            ti->Release();
        }
        lib->Release();
    }
    CoUninitialize();
    std::fclose(f);
    return 0;
}

