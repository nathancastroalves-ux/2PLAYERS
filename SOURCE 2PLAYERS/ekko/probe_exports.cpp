#include <windows.h>
#include <cstdio>
int main(){
  const char* libs[]={"spoolss.dll","winspool.drv","rpcrt4.dll"};
  const char* names[]={"RpcOpenPrinter","RpcRemoteFindFirstPrinterChangeNotificationEx","RpcRemoteFindFirstPrinterChangeNotification","RpcClosePrinter","OpenPrinterW","RpcStringBindingComposeW","RpcBindingFromStringBindingW"};
  for(auto lib:libs){ HMODULE h=LoadLibraryA(lib); printf("%s=%p\n",lib,(void*)h);
    if(h) for(auto n:names){ void* p=(void*)GetProcAddress(h,n); if(p) printf("  %s -> %p\n",n,p); } }
  return 0;
}