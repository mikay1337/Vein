# Vendored third-party libraries

Each dependency lives in its own subdirectory and is added to the build only
when the consuming feature is enabled (see `thirdparty/CMakeLists.txt`).

## pepdb

- Upstream: https://github.com/mikay1337/pepdb
- Vendored commit: `7d6b803bc63a8a7f12197e5bc84933c29bc009e9` (tag `v0.1.0`)
- License: MIT (`pepdb/LICENSE`); it bundles `raw_pdb` (BSD-2-Clause) -
  see `pepdb/THIRD_PARTY_NOTICES.md`.
- Targets: `peview::peview` (PE parsing) and `pdbview::pdbview` (PDB 7.0 /
  MSF parsing). Vein always links `peview` (its PE parser) and links
  `pdbview` only when `VEIN_ENABLE_PEPDB=ON`.
- Used by: `include/vein/pe/image.hpp` / `src/pe/image.cpp` for PE parsing,
  and `src/loadedr/ntdll_symbols.cpp` to resolve `LdrpHandleTlsData` and
  `LdrpTlsList` from the target ntdll's PDB for the loader-owned TLS path.
- Bumped by replacing the directory with a fresh checkout of the desired
  commit; keep `PEPDB_BUILD_TESTS`/`PEPDB_BUILD_FUZZERS` off (they are forced
  in `thirdparty/CMakeLists.txt`). The upstream `.github/`, `.vscode/`,
  `examples/`, `fuzz/` and `.git` directories are not vendored.

`-DVEIN_ENABLE_PEPDB=OFF` only drops `pdbview`; the resolver then reports
"unresolved" and the loader-owned TLS path falls back to the exact-build table
in `src/injection_host.cpp`. PE parsing (`peview`) is always available.
