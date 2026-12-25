#include <cstdio>
#include <fstream>
#include <vector>
#include <string>
#include "module_loader.h"
int main(){
  std::ifstream f("spool_potato_dll.dll", std::ios::binary);
  std::vector<unsigned char> img((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  if(img.empty()){ printf("{\"ok\":false,\"erro\":\"imagem\"}\n"); return 1; }
  module_result r = load_module_image(img, "ModuleMain");
  printf("%s\n", r.ok ? r.output.c_str() : ("{\"ok\":false,\"erro\":\"" + r.error + "\"}").c_str());
  return 0;
}