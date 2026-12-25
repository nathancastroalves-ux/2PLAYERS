#include <windows.h>
#include <cstdio>
#include <cstring>
extern "C" void alvo(){ printf("alvo chamado\n"); ExitProcess(42); }
static unsigned ssn_de(const char* n){ HMODULE nt=GetModuleHandleW(L"ntdll.dll"); const BYTE* f=(const BYTE*)GetProcAddress(nt,n); for(int i=0;i<32&&f;i++){ if(f[i]==0x4C&&f[i+1]==0x8B&&f[i+2]==0xD1&&f[i+3]==0xB8){ unsigned s; memcpy(&s,f+i+4,4); return s; } } return 0; }
static unsigned long long gadget(){ HMODULE nt=GetModuleHandleW(L"ntdll.dll"); const BYTE* b=(const BYTE*)nt; auto* dos=(const IMAGE_DOS_HEADER*)b; auto* nh=(const IMAGE_NT_HEADERS64*)(b+dos->e_lfanew); const BYTE* t=b+nh->OptionalHeader.BaseOfCode; for(size_t i=0;i+3<nh->OptionalHeader.SizeOfCode;i++){ if(t[i]==0x0F&&t[i+1]==0x05&&t[i+2]==0xC3) return (unsigned long long)(t+i); } return 0; }
int main(){
  void* m=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
  unsigned char c1[]={0x48,0xB8,0,0,0,0,0,0,0,0,0xFF,0xE0};
  unsigned long long a=(unsigned long long)&alvo; memcpy(c1+2,&a,8); memcpy(m,c1,sizeof(c1));
  printf("teste jmp...\n"); ((void(*)())m)();
  return 0;
}