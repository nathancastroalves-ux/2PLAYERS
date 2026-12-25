#include <windows.h>
#include <cstdio>
int main(){
  HANDLE f=CreateFileW(L"C:\\Windows\\Temp\\2p_priv.txt",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
  if(f!=INVALID_HANDLE_VALUE){ const char* t="ok"; DWORD w=0; WriteFile(f,t,2,&w,NULL); CloseHandle(f);} 
  return 0;
}