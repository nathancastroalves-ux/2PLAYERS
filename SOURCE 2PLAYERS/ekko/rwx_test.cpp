#include <windows.h>
#include <cstdio>
int main(){
  unsigned char code[]={0xB8,0x2A,0,0,0,0xC3};
  void* m=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
  if(!m){ printf("alloc fail %lu\n",GetLastError()); return 1; }
  memcpy(m,code,sizeof(code));
  int v=((int(*)())m)();
  printf("rwx ok %d\n", v);
  return 0;
}