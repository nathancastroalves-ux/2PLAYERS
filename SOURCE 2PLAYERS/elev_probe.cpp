#include <windows.h>
#include <objbase.h>
#include <cstdio>

static const CLSID CLSID_Elevator =
    {0x708860E0, 0xF641, 0x4611, {0x88, 0x95, 0x7D, 0x86, 0x7D, 0xD3, 0x67, 0x5B}};

static const IID IIDs[] = {
    {0x463ABECF, 0x410D, 0x407F, {0x8A, 0xF5, 0x0D, 0xF3, 0x5A, 0x00, 0x5C, 0xC8}},
    {0xA949CB4E, 0xC4F9, 0x44C4, {0xB2, 0x18, 0x23, 0xB6, 0xA2, 0x4D, 0x1A, 0x20}},
    {0x1BF5208B, 0x295F, 0x4992, {0xB5, 0xF4, 0x3A, 0x9B, 0xB6, 0x49, 0x48, 0x38}},
};
static const char* NOMES[] = {"463ABECF (IElevator classica)",
                              "A949CB4E (IElevator2?)",
                              "1BF5208B (registrada no sistema)"};

int main() {
    FILE* f = std::fopen("elevator_probe.txt", "w");
    if (!f) return 1;
    const HRESULT ini = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    std::fprintf(f, "CoInitializeEx=0x%08lx\n", static_cast<unsigned long>(ini));
    for (int i = 0; i < 3; ++i) {
        IUnknown* obj = nullptr;
        const HRESULT hr = CoCreateInstance(CLSID_Elevator, nullptr, CLSCTX_LOCAL_SERVER,
                                            IIDs[i], reinterpret_cast<void**>(&obj));
        std::fprintf(f, "IID %-32s -> 0x%08lx %s\n", NOMES[i],
                     static_cast<unsigned long>(hr),
                     hr == S_OK ? "S_OK" : (hr == REGDB_E_IIDNOTREG ? "IIDNAOREGISTRADO" :
                     (hr == E_ACCESSDENIED ? "ACESSO_NEGADO" : "outro")));
        if (obj) obj->Release();
    }
    CoUninitialize();
    std::fclose(f);
    return 0;
}
