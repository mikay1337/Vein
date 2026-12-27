# Third-party dependencies

Vein does not vendor its dependencies. Resolution lives in
`cmake/vein_dependencies.cmake`, included from the top-level `CMakeLists.txt`.

- If a parent project already defines `asmjit::asmjit` (or `peview::peview` /
  `pdbview::pdbview`), that target is reused as-is — no lookup, no fetch.
- Otherwise the dependency is fetched with `FetchContent` from the mikay1337
  fork, tracking the **latest upstream commit** on its default branch.

| Dependency | Upstream | Fetched revision | Targets Vein links |
|---|---|---|---|
| asmjit | https://github.com/mikay1337/asmjit | `master` | `asmjit::asmjit` (static) |
| pepdb | https://github.com/mikay1337/pepdb | `main` | `peview::peview` (always), `pdbview::pdbview` (when `VEIN_ENABLE_PEPDB=ON`) |

- `peview` parses PE images for `vein::Image` (`include/vein/pe/image.hpp`).
- `pdbview` resolves internal ntdll symbols (`LdrpHandleTlsData`,
  `LdrpTlsList`, `LdrpReleaseTlsEntry`) from the target's PDB in
  `src/loadedr/ntdll_symbols.cpp`.
- asmjit is consumed as a static library so `vein.lib` consumers do not need
  `asmjit.dll` at runtime.

## Options

| Option | Default | Meaning |
|---|---|---|
| `VEIN_FETCH_DEPENDENCIES` | `ON` | Fetch missing dependencies. `OFF` turns a missing target into a hard error. |
| `VEIN_ENABLE_PEPDB` | `ON` | Link `pdbview`. `OFF` drops PDB symbol resolution and the loader-owned TLS path falls back to the exact-build table. |
| `VEIN_ASMJIT_GIT_TAG` | `master` | asmjit revision to fetch: a branch, tag, or commit SHA. |
| `VEIN_PEPDB_GIT_TAG` | `main` | pepdb revision to fetch: a branch, tag, or commit SHA. |

## Reproducible builds

Tracking a branch means every fresh configure picks up the newest upstream
commit, so a build is not byte-for-byte reproducible. To freeze a revision:

```powershell
cmake --preset x64 -DVEIN_ASMJIT_GIT_TAG=v1.25 -DVEIN_PEPDB_GIT_TAG=v0.1.0
```

A tag or commit SHA is fetched exactly; only a raw commit SHA disables the
shallow clone (history is needed to reach it). A parent project that provides
the target is the other way to pin, without fetching at all.

## Points to keep in mind

- Bumping: leave the tags alone and the next configure takes the latest fork
  `master` / `main`; clear `out/` (or `_deps/`) if a stale checkout lingers.
- `PEPDB_BUILD_TESTS` / `PEPDB_BUILD_FUZZERS` are forced `OFF` before the
  fetched pepdb subproject is configured.
- One asmjit per binary (ADR 0003): an existing `asmjit::asmjit` target is
  reused rather than fetched a second time.
- A partial pepdb (`peview::peview` without `pdbview::pdbview`) is a
  configuration error instead of silently mixing a provided target with a
  fetched copy.
- `VEIN_ENABLE_PEPDB=OFF` only drops `pdbview`; PE parsing through `peview` is
  always available.
