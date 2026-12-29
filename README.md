# 2PLAYERS

Open-source Windows userland C2 / red-team framework (x64): a two-stage loader plus
native agent, a multi-tenant operator panel and an Electron desktop client. Built
for authorized security research, penetration tests and lab exercises on Windows
10 and 11.

## Release 1.1.2.0

**29 December 2026** — Microsoft Store-signed MSIX for Windows x64:

- [Download 2PLAYERS 1.1.2.0](https://nathancastroalves-ux.github.io/2PLAYERS/download.html)
- [Microsoft Store listing](https://apps.microsoft.com/detail/9NQG5870F0JS)
- SHA-256: `a342dbb253b72fddb4f78ab24ad240bc2c68f7f84dc97afdfa195760ea116200`
- Stability fixes: automatic persistence uses Run/Startup/COM/task via COM (no
  shell `schtasks`/`sc.exe`); the `Agent` mutex is acquired before installers;
  resident/agent spawning is idempotent.

## Components

| Path | Role |
|---|---|
| `SOURCE 2PLAYERS/` | C++20 agent and loader. Two-stage: `payload.bin = [16-byte nonce][AES-256-CTR]`; W^X in-memory mapping, imports by hash, `TpAllocWork`/`TpPostWork` execution with `CreateThread` fallback. Agent operations include remote shell, file/process/service/registry control, screen streaming, keylogging, browser credential extraction, Wi-Fi/RDP artifacts, an LSASS dump path, privilege/elevation probes, persistence, C2 failover (HTTPS endpoints, WinHTTP proxy, DNS TXT over DoH, Telegram), and self-update with rollback. |
| `PAINEL 2PLAYERS/` | Node.js multi-tenant C2 panel: ECDH P-256 + AES-256-GCM agent transport, optional mTLS, RBAC, encrypted vault with rotation and restore drills, audit log, build/pack tools, web UI and a test suite. |
| `PANEL-EXE/` | Electron desktop client for the panel. |
| `third_party/` | Vendored components with their own licenses (GodPotato, COFFLoader, LevelDB, Snappy, Monocypher, stack spoof). |

A capability probe reports Defender, ASR, SAC, LSA protection, VBS/HVCI,
Administrator Protection, MOTW and proxy state to the panel.

## Build

Windows 10/11 x64. Requirements:

- MinGW-w64 `g++` (C++20) and `windres`
- Node.js 24 (the build scripts look for `PAINEL 2PLAYERS\runtime\node.exe` and
  then `C:\Program Files\nodejs\node.exe`)
- Electron and electron-builder for `PANEL-EXE` (`npm install`)

```bat
BUILD.cmd
PAINEL 2PLAYERS\PAINEL.bat
```

`BUILD.cmd` builds the dependencies and the loader/agent, encrypts the stage and
copies the artifacts into `PAINEL 2PLAYERS\data`. `PAINEL.bat` starts the panel;
the root token is created on first run in `PAINEL 2PLAYERS\panel_token.txt`.

Tests:

```bat
PAINEL 2PLAYERS\runtime\node.exe PAINEL 2PLAYERS\tools\ci.mjs --sem-build
```

Local laboratory tooling is not part of this source snapshot: the Arkari LLVM
obfuscator plugin, the local Windows SDK, VM harnesses, the bundled Node runtime
and the prebuilt installer helper `2p_taskname.exe`. The build falls back to the
GCC path when Arkari is absent.

## Notes

- Kernel mode is retired; this is a userland implementation.
- The public snapshot excludes laboratory evidence, logs, captured data and
  signing keys.
- TLS validates the Windows certificate chain by default; a per-tenant SHA-256
  pin is optional.

## License

MIT — see `LICENSE`. Third-party components keep their own licenses; see the
license files in `third_party/` and `SOURCE 2PLAYERS/third_party/`, and
`THIRD_PARTY-NOTICES.md`.

## Scope

2PLAYERS is intended for authorized security testing, red-team labs and security
research. Use it only on systems you own or are explicitly authorized to test.

## Contact

Project: 2PLAYERS — https://github.com/nathancastroalves-ux/2PLAYERS
