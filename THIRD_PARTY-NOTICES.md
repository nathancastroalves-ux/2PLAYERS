# Third-party notices

The 2PLAYERS source code is MIT-licensed (see `LICENSE`). The following
components are bundled under their own licenses; the corresponding license
files are kept in place:

| Component | License | Location |
|---|---|---|
| GodPotato | Apache-2.0 | `third_party/godpotato/LICENSE` |
| COFFLoader (TrustedSec) | BSD-style (see file) | `SOURCE 2PLAYERS/third_party/coffloader/LICENSE.txt` |
| LevelDB | BSD-3-Clause | `SOURCE 2PLAYERS/third_party/leveldb/LICENSE` |
| Snappy | BSD-3-Clause | `SOURCE 2PLAYERS/third_party/snappy/COPYING` |
| Monocypher | BSD-2-Clause or CC0 (dual) | `SOURCE 2PLAYERS/third_party/monocypher/LICENCE.md` |
| stack_spoof | BSD-3-Clause (c) 2025 vmptrst | `SOURCE 2PLAYERS/stack_spoof/LICENSE` |

Some source files implement techniques described in public security research;
credits and references are kept in the file headers where the original authors
provided them.

Electron, Chromium and the npm dependencies of `PANEL-EXE` are not vendored in
this source snapshot. Installing them with `npm install` brings their licenses
under `PANEL-EXE/node_modules/`.
