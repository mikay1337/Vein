# Third-party dependencies

Vein does not vendor its dependencies. Each one is resolved with
`find_package(... CONFIG)` first, and fetched from the pinned upstream fork
with `FetchContent` when no package is installed. Resolution lives in
`cmake/vein_dependencies.cmake` (included from the top-level `CMakeLists.txt`).

| Dependency | Upstream | Version | Targets Vein links |
|---|---|---|---|
| asmjit | https://github.com/mikay1337/asmjit | 1.25.0 (`c5e044a`) | `asmjit::asmjit` (static) |
| pepdb | https://github.com/mikay1337/pepdb | 0.1.0 (`v0.1.0`) | `peview::peview` (always), `pdbview::pdbview` (when `VEIN_ENABLE_PEPDB=ON`) |

- `peview` parses PE images for `vein::Image` (`include/vein/pe/image.hpp`).
- `pdbview` resolves internal ntdll symbols (`LdrpHandleTlsData`,
  `LdrpTlsList`, `LdrpReleaseTlsEntry`) from the target's PDB in
  `src/loadedr/ntdll_symbols.cpp`.
- asmjit is consumed as a static library so `vein.lib` consumers do not need
  `asmjit.dll` at runtime.

## Options

| Option | Default | Meaning |
|---|---|---|
| `VEIN_FETCH_DEPENDENCIES` | `ON` | Allow the `FetchContent` fallback when a package is missing. |
| `VEIN_USE_SYSTEM_ASMJIT` | `OFF` | Require an installed asmjit 1.25 package; never fetch. |
| `VEIN_USE_SYSTEM_PEPDB` | `OFF` | Require installed peview/pdbview packages; never fetch. |
| `VEIN_ENABLE_PEPDB` | `ON` | Link `pdbview`. `OFF` drops PDB symbol resolution and the loader-owned TLS path falls back to the exact-build table. |

## How resolution works

1. `find_package(asmjit CONFIG)` (asmjit ships no `ConfigVersion.cmake`, so
   the lookup is unversioned and the version is verified from the installed
   `asmjit/core/build_defs.h`; anything older than 1.25 fails).
2. `find_package(peview CONFIG)` and, when `VEIN_ENABLE_PEPDB=ON`,
   `find_package(pdbview CONFIG)`. A partial pepdb install is an error.
3. Any unresolved dependency is fetched with `FetchContent` from the fork and
   tag above, unless fetching is disabled.

Installed packages are forced to `IMPORTED_NO_SYSTEM` so their include paths
precede stale system/vcpkg copies: an asmjit 1.13 in `vcpkg` cannot shadow the
resolved 1.25 package.

## Points to keep in mind

- The `asmjit` fork's master tracks 1.25.0 but has no tags/releases, so the
  FetchContent pin is a commit; bump `VEIN_ASMJIT_GIT_TAG` and
  `VEIN_ASMJIT_MIN_VERSION` together.
- `PEPDB_BUILD_TESTS` / `PEPDB_BUILD_FUZZERS` are forced `OFF` before the
  fetched pepdb subproject is configured.
- A parent project that already provides `asmjit::asmjit` (for example
  VeilHook pinned to the same version) reuses it instead of fetching a second
  copy, keeping one asmjit per binary (ADR 0003).
- `VEIN_ENABLE_PEPDB=OFF` only drops `pdbview`; PE parsing through `peview` is
  always available.
