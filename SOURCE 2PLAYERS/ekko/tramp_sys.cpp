#include <windows.h>
#include <cstdio>
#include <cstring>
static unsigned ssn_de(const char* n){ HMODULE nt=GetModuleHandleW(L"ntdll.dll"); const BYTE* f=(const BYTE*)GetProcAddress(nt,n); for(int i=0;i<32&&f;i++){ if(f[i]==0x4C&&f[i+1]==0x8B&&f[i+2]==0xD1&&f[i+3]==0xB8){ unsigned s; memcpy(&s,f+i+4,4); return s; } } return 0; }
static unsigned long long gadget(){ HMODULE nt=GetModuleHandleW(L"ntdll.dll"); const BYTE* b=(const BYTE*)nt; auto* dos=(const IMAGE_DOS_HEADER*)b; auto* nh=(const IMAGE_NT_HEADERS64*)(b+dos->e_lfanew); const BYTE* t=b+nh->OptionalHeader.BaseOfCode; for(size_t i=0;i+3<nh->OptionalHeader.SizeOfCode;i++){ if(t[i]==0x0F&&t[i+1]==0x05&&t[i+2]==0xC3) return (unsigned long long)(t+i); } return 0; }
int main(){
  unsigned ssn=ssn_de("NtQuerySystemInformation"); unsigned long long g=gadget(); printf("ssn=%u gadget=%p\n",ssn,(void*)g);
  void* m=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
  unsigned char c[32]={}; size_t p=0; unsigned char h[]={0x4C,0x8B,0xD1,0xB8}; memcpy(c+p,h,4); p+=4; memcpy(c+p,&ssn,4); p+=4; unsigned char l[]={0x48,0xB8}; memcpy(c+p,l,2); p+=2; memcpy(c+p,&g,8); p+=8; unsigned char j[]={0xFF,0xE0}; memcpy(c+p,j,2); p+=2; memcpy(m,c,p);
  unsigned char buf[64]={}; unsigned long ret=0; printf("chamando...\n");
  long st=((long(*)(unsigned long,void*,unsigned long,unsigned long*))m)(0,buf,sizeof(buf),&ret);
  printf("status=0x%08lx\n",st);
  return 0;
}