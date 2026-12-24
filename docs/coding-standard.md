# Vein Coding Standard

This standard describes the conventions the repository actually enforces. It is
matched by `.clang-format`, `.clang-tidy` and `CMakeLists.txt`; when the prose
and the tooling disagree, the tooling wins and this file is the bug.

## Language Baseline

- C++23 is mandatory (`CMAKE_CXX_STANDARD 23`, `CMAKE_CXX_EXTENSIONS OFF`).
  MSVC builds it as `/std:c++latest`.
- Do not write outdated C-style idioms when a modern, type-safe alternative
  exists.
- Prefer the standard library over hand-rolled equivalents, but never sacrifice
  correctness or clarity for novelty.

## Formatting

Formatting is owned by `clang-format` (`.clang-format`); do not hand-format
around it.

- 2-space indent, no tabs, 120 columns.
- Allman braces for namespaces, classes, structs, enums, functions and control
  flow; `else`/`catch` on their own line.
- Left-bound pointers and references: `void* p`, `const T& value`.
- Trailing return types for free functions and lambdas:
  `auto load(const wchar_t* path) -> Result<Image>`.
- `auto` for local variables when the type is already obvious from the
  initializer.
- `IndentPPDirectives: None`; `#include` blocks stay unindented.
- Multi-line namespaces close with a comment: `}  // namespace vein`; short
  helpers may keep the compact `namespace vein { ... }` form.

Include order: `Windows.h` first when a header needs it, then standard headers
(C headers before C++ headers is not required, but keep one block sorted), then
third-party headers, then project headers, each group separated by a blank line.

## Output and Logging

- Console output goes through `std::print` / `std::println` (`<print>`).
  `std::println(stderr, ...)` writes to the error stream.
- Never introduce `printf`, `fprintf`, `snprintf`, `sprintf` or `puts` for
  console output.
- The only remaining C stdio use is genuine file-stream work (`std::FILE*`,
  `_wfopen_s`, `fread`, `fwrite`, `fclose`, `fseek`, `ftell`). That is allowed,
  because `<print>` cannot open files.
- Use `std::format` for building strings; the `VEIN_LOG*` macros in
  `include/vein/core/options.hpp` are `std::format` based.
- Do not use printf-style variadic formatting APIs; they are not type safe and
  cannot be checked at compile time.
- Because `std::print` writes UTF-8 and does not translate paths, convert wide
  strings explicitly (`path.string()`), never pass a `const wchar_t*` into a
  `{}` slot.
- Hex-format signed values through an unsigned cast: `std::format("{:08X}",
  static_cast<unsigned>(nt_status))`. A negative `int` formats as
  `-3FFFFECB`, which silently prints the wrong bit pattern.

## String Handling

- Prefer `std::string_view` for non-owning string parameters.
- Prefer `std::format` for interpolation; build keys and messages with it
  instead of `snprintf` into a fixed buffer.
- Use `append`/`reserve` for repeated construction; do not blindly rewrite every
  `operator+`.
- Convert from wide to narrow deliberately; never rely on implicit lossy
  conversion.

## Error Handling

- Recoverable failures return `vein::Result<T>` (`include/vein/core/result.hpp`),
  not exceptions, not raw `bool` + out-parameter. `Result<void>` covers
  side-effect-only operations.
- Errors carry `ErrorCode`, a human message, `nt_status`, `win32_error` and the
  `MapStage` when the failure happened in the ManualMap pipeline.
- Do not introduce `std::expected` in the public or internal API alongside
  `Result<T>`; that would add a second, incompatible error channel. `Result<T>`
  is the Vein error channel.
- `std::optional<T>` is for "value may legitimately be absent", not for errors.
- Public entry points must not throw across the ABI boundary.

## Modern C++ Facilities

- Prefer `std::span` for non-owning contiguous ranges and `std::array` for
  fixed-size buffers.
- Prefer concepts for compile-time constraints; the codegen layer already
  constrains architecture traits this way.
- Prefer RAII (see `include/vein/core/handle.hpp`) over manual cleanup; every
  handle, mapping and remote allocation needs an owner.
- Prefer standard algorithms and ranges where they read better.
- Avoid unnecessary manual memory management and avoid unnecessary allocations
  or copies, especially in code that runs inside the target process.

## Naming

- Types, enums, concepts: `PascalCase` (`RemoteMemory`, `MapStage`).
- Functions and methods: `snake_case` (`resolve_ntdll_tls_symbols`,
  `load_file`); member functions that are cheap accessors still use
  `snake_case`.
- Variables, parameters and struct fields: `snake_case` (`image_base`,
  `nt_status`).
- Compile-time constants: `kPascalCase` (`kPageSize`, `kStatusSuccess`,
  `kUnloadBlockSize`).
- Macros: `VEIN_` / `WIN32`-style upper snake casing (`VEIN_LOG_ERROR`).
- Enumeration values: `PascalCase` (`MapStage::DllMain`).
- Namespaces: lower snake casing, rooted at `vein` (`vein::codegen`,
  `vein::remote`, `vein::loadedr`).
- Booleans read as predicates (`success()`, `has_value()`), not as nouns.

## Comments and Documentation

- `//` for explanatory comments; there are no `//!` doc comments in this
  repository.
- Every non-obvious decision gets a comment stating *why*, especially around
  Windows loader internals, shellcode and rollback paths.
- Reference PRD/Milestone identifiers when a block exists because of a specific
  requirement (`// M9 C4 (P1-2): undo the modules loaded ...`).
- Keep comments accurate; a stale comment on a security-sensitive path is a
  defect.

## Tests

- Every behavioural fix ships with a test. The suite is `ctest` and must stay
  green on both presets (`x64-release`, `x86-release`).
- Test executables follow the existing shape: a `g_failures` counter, a
  `check(bool, const char*)` helper, and a one-line `OK` / `FAILED` summary.
- Fixes to the injector are covered by both the focused per-stage test
  (`vein_mm_module_test`) and the end-to-end `vein_manual_map_test` /
  `vein_hardening_test` where the behaviour is observable there.
- Do not weaken an assertion to make a test pass; a real platform limitation is
  recorded as an explicit skip.

## Tooling

- `clang-format` runs on every touched C++ file. This repository's standard is
  declared as `Standard: Latest` in `.clang-format`, because clang-format has no
  `c++23` enumerator yet; `Latest` is the newest standard the installed version
  understands.
- `clang-tidy` is limited to correctness, lifetime and UB checks
  (`bugprone-*`, `cert-*`, `clang-analyzer-*`, `concurrency-*`, `misc-*`).
  Style and naming checks stay off because clang-format and this document own
  them.
- Builds are `/W4 /permissive-`; new warnings are treated as defects, not
  noise.

## Code Review Requirements

- Reject unnecessary C-style idioms, unsafe ownership and lifetime assumptions,
  and unjustified allocations or copies.
- Verify exception safety and resource lifetime, including every error path that
  can leave a remote mapping, TLS slot or module behind.
- Verify that abstractions have a clear purpose; do not add a layer to hide a
  bug.
- Never sacrifice correctness for superficial modernization.

## Important

Modern C++ does not mean using the newest language features everywhere. Pick
the abstraction that best fits the problem, weighing performance, readability,
maintainability and safety.
