#!/usr/bin/env bash
# Gera o blob flat do stub do Binder v2. Roda no VPS (gcc Linux x86_64).
set -euo pipefail
cd "$(dirname "$0")"
gcc -std=gnu11 -c -O2 -fPIC -fno-stack-protector -fno-asynchronous-unwind-tables \
    -fno-exceptions -ffreestanding -fno-builtin -fno-common -mno-red-zone \
    -fno-ident -c binder_stub.c -o binder_stub.o
gcc -c binder_start.S -o binder_start.o
gcc -nostdlib -static -Wl,--build-id=none -Wl,--oformat=binary \
    -Wl,-T,binder.ld -Wl,-e,_start -o binder_stub.bin \
    binder_start.o binder_stub.o
ls -l binder_stub.bin
xxd -l 16 binder_stub.bin
tail -c 32 binder_stub.bin | xxd
