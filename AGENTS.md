# Vein — Agent Instructions

Before writing or reviewing code, read `docs/coding-standard.md`. It is the
authoritative style, error-handling, output and testing contract for this
repository; `.clang-format`, `.clang-tidy` and `CMakeLists.txt` enforce it.

Non-negotiables:

- C++23, MSVC `/W4 /permissive-`. New warnings are defects.
- Console output uses `std::print` / `std::println`; never add `printf`-family
  calls. `std::FILE*` streams are only for real file I/O.
- Recoverable failure returns `vein::Result<T>` with an `ErrorCode`; no new
  `std::expected` channel, no throwing across the ABI.
- Every behavioural change ships with a test. `ctest` must pass on both
  `x64-release` and `x86-release` presets.
- Dependency targets (`asmjit::asmjit`, `peview::peview`, `pdbview::pdbview`)
  are resolved in `cmake/vein_dependencies.cmake`; reuse an existing target,
  otherwise FetchContent the `mikay1337` fork. Do not add `find_package`.
