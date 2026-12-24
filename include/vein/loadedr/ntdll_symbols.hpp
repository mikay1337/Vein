#pragma once

// PDB-based resolution of internal ntdll symbols (loader-owned TLS).
//
// The loader-owned TLS path needs two symbols that ntdll never exports:
//   * LdrpHandleTlsData - builds the TLS block/node for a module
//   * LdrpTlsList       - the loader's LDRP_TLS_ENTRY list head
//
// Historically these were a hard-coded table of (TimeDateStamp, SizeOfImage,
// Machine) -> RVA for two exact builds we had spiked. That table only covers
// the machine it was spiked on. This module replaces it with a PDB lookup
// driven by the symbol server, so any build with a published PDB resolves:
//
//   1. read the target ntdll's CodeView `RSDS` record (GUID + age) and the
//      PDB file name from the in-memory PE headers (Debug directory),
//   2. look the PDB up in a local symbol cache, falling back to the public
//      Microsoft symbol server (`srv*<cache>*https://msdl.microsoft.com/...`),
//   3. parse it with pdbview (pepdb) and read the two symbol RVAs.
//
// Everything here is host-side and read-only; nothing is written into the
// target. Resolution failing is not an error: the caller falls back to the
// manual TLS path (the stub's in-target gate re-validates whatever RVA we
// hand it, so a wrong symbol can never be executed).
//
// When VEIN_ENABLE_PEPDB=0 the whole thing compiles to "unresolvable" and the
// caller uses the legacy behaviour.

#include <cstdint>
#include <string>

#include "vein/core/arch.hpp"
#include "vein/process/process.hpp"

namespace vein
{
class RemoteMemory;
}

namespace vein::loadedr
{

// Internal ntdll symbols the loader-owned TLS path needs.
struct NtdllTlsSymbols
{
  // RVA of LdrpHandleTlsData within the ntdll image.
  std::uint32_t handle_tls_rva{0};
  // RVA of the LdrpTlsList head (a LIST_ENTRY / LDRP_TLS_ENTRY sentinel).
  std::uint32_t tls_list_rva{0};
  // First bytes of the handler as they appear in memory, used by the stub's
  // in-target gate. Zero when the bytes could not be read.
  std::uint64_t handle_prologue{0};
  // Appended in M9 C2 (P0-1 step 1): LdrpReleaseTlsEntry, the loader's own
  // internal helper that unlinks a LDRP_TLS_ENTRY, clears its TLS bitmap bit
  // and frees the node. Needed by the target-side rollback stub (C3); it is
  // resolved here so the *shared* gate can cover handler and releaser.
  std::uint32_t release_tls_rva{0};
  // First bytes of the releaser as they appear in memory (same contract as
  // handle_prologue). Zero when the bytes could not be read.
  std::uint64_t release_prologue{0};
  // PDB identity that produced the RVAs (diagnostics only).
  std::string pdb_name{};
  std::uint32_t pdb_age{0};
  std::uint32_t pdb_signature{0};
  // Appended in M9 C7 (P1-6): RSDS GUID bytes of that identity, so a caller can
  // validate the PDB file it is about to trust (see pdb_matches_identity).
  std::uint8_t pdb_guid[16]{};
};

// Resolves the internal ntdll TLS symbols for the target.
//
// Search order: VEIN_NT_SYMBOL_PATH / _NT_SYMBOL_PATH cache (if set) ->
// %LOCALAPPDATA%\Vein\symbols -> the Microsoft symbol server.
//
// Handler and list head keep their original contract (both present or the
// result stays at zero -> manual TLS). The rollback releaser is resolved
// independently: a PDB without it still yields a usable adoption pair, it just
// leaves `release_tls_rva` at zero, which closes the shared rollback gate.
auto resolve_ntdll_tls_symbols(Process& process, const RemoteMemory& mem, std::uintptr_t ntdll_base,
                               std::uint64_t ntdll_size) -> NtdllTlsSymbols;

// Shared gate for the loader-owned TLS path: the handler, the list head and
// the releaser were all resolved from one PDB, and both code prologues were
// read from the target's memory. True only when a target-side rollback stub
// could be pointed at a verified LdrpReleaseTlsEntry.
//
// Deliberately separate from adoption: the TLS stage may still adopt
// loader-owned TLS when this is false (it only needs the handler), but
// `release_image` must not attempt a rollback it cannot verify.
auto loader_tls_gate_ready(const NtdllTlsSymbols& symbols, std::uint64_t ntdll_size) -> bool;

// Validates a PDB file against the CodeView identity of the target: true only
// when the PDB at `path` parses and its GUID equals `guid` (the 16 raw RSDS
// bytes). Cached and downloaded PDBs go through this before they are trusted,
// so a corrupted, partial, or wrong-server file is treated as unresolved
// instead of feeding wrong RVAs to the resolver. False when no PDB parser is
// compiled in.
//
// Only the GUID is compared: the PDB header's own age is not reliable (tooling
// can bump it after link - observed 4 in wntdll.pdb vs 1 in its RSDS record).
auto pdb_matches_identity(const std::string& path, const std::uint8_t guid[16]) -> bool;

// The cache directory used for symbol downloads (created on demand).
auto symbol_cache_dir() -> std::string;

// Explicit symbol path (mirrors the debugger convention:
// "cache*server" / "srv*..."), else the environment.
auto symbol_path() -> std::string;

}  // namespace vein::loadedr
