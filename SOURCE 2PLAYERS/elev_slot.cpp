#include <windows.h>
#include <objbase.h>
#include <cstdio>
#include <string>
#include <vector>

static const CLSID CLSID_Elevator =
    {0x708860E0, 0xF641, 0x4611, {0x88, 0x95, 0x7D, 0x86, 0x7D, 0xD3, 0x67, 0x5B}};
static const IID IID_Elevator =
    {0x1BF5208B, 0x295F, 0x4992, {0xB5, 0xF4, 0x3A, 0x9B, 0xB6, 0x49, 0x48, 0x38}};

typedef HRESULT(STDMETHODCALLTYPE* MetodoFn)(void*, BSTR, BSTR*);

int main(int argc, char** argv) {
    const int slot = argc > 1 ? std::atoi(argv[1]) : 3;
    FILE* out = std::fopen("slot_result.txt", "a");
    if (!out) return 1;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    void* obj = nullptr;
    const HRESULT hr = CoCreateInstance(CLSID_Elevator, nullptr, CLSCTX_LOCAL_SERVER,
                                        IID_Elevator, &obj);
    if (FAILED(hr) || !obj) { std::fprintf(out, "slot %d: criacao falhou 0x%08lx\n", slot, (unsigned long)hr); std::fclose(out); return 1; }
    void** vt = *reinterpret_cast<void***>(obj);
    BSTR entrada = SysAllocString(L"teste");
    BSTR saida = nullptr;
    MetodoFn fn = reinterpret_cast<MetodoFn>(vt[slot]);
    std::fprintf(out, "slot %d: chamando %p ... ", slot, (void*)fn);
    std::fflush(out);
    const HRESULT r = fn(obj, entrada, &saida);
    std::fprintf(out, "hr=0x%08lx", (unsigned long)r);
    if (saida) { std::fprintf(out, " saida=%u bytes", SysStringByteLen(saida)); SysFreeString(saida); }
    std::fprintf(out, "\n");
    SysFreeString(entrada);
    reinterpret_cast<IUnknown*>(obj)->Release();
    CoUninitialize();
    std::fclose(out);
    return 0;
}
