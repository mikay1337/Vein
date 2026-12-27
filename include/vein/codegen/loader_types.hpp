#pragma once

// Host/shellcode-shared layout for the loader request block (M7). The block
// lives in the stub's RW data page; the host writes it during deploy, the
// shellcode reads it in-target. Target-width pointers only.
//
//   x64: +0x00 dwFlags(u32), +0x08 path_ptr, +0x10 status_slot,
//        +0x18 result_slot
//   x86: +0x00 dwFlags(u32), +0x08 path_ptr, +0x0C status_slot,
//        +0x10 result_slot   (+0x04 is alignment padding)
//
// hFile is always NULL (LoadLibraryExW arg 2, called by LoadLibraryX) and is
// not stored in the block; the shellcode passes 0 directly.

#include <cstddef>
#include <cstdint>

#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

inline constexpr Symbol k_symbol_loader_request = "LoaderRequest";

// Offsets mirrored by the shellcode (api_modules.hpp).
inline constexpr std::uint32_t kLoaderReqFlagsX64 = 0x00;
inline constexpr std::uint32_t kLoaderReqPathX64 = 0x08;
inline constexpr std::uint32_t kLoaderReqStatusX64 = 0x10;
inline constexpr std::uint32_t kLoaderReqResultX64 = 0x18;
inline constexpr std::uint32_t kLoaderReqFlagsX86 = 0x00;
inline constexpr std::uint32_t kLoaderReqPathX86 = 0x08;
inline constexpr std::uint32_t kLoaderReqStatusX86 = 0x0C;
inline constexpr std::uint32_t kLoaderReqResultX86 = 0x10;

template <class Traits>
struct LoaderRequest
{
  using Ptr = typename Traits::Ptr;
  std::uint32_t dwFlags{0};
  std::uint32_t reserved0{0};  // x64 alignment; x86: part of path_ptr slot math below
  Ptr path_ptr{0};
  Ptr status_slot{0};
  Ptr result_slot{0};
};

static_assert(offsetof(LoaderRequest<TraitsX64>, path_ptr) == 0x08);
static_assert(offsetof(LoaderRequest<TraitsX64>, status_slot) == 0x10);
static_assert(offsetof(LoaderRequest<TraitsX64>, result_slot) == 0x18);
static_assert(offsetof(LoaderRequest<TraitsX86>, dwFlags) == 0x00);
static_assert(offsetof(LoaderRequest<TraitsX86>, reserved0) == 0x04);
static_assert(offsetof(LoaderRequest<TraitsX86>, path_ptr) == 0x08);
static_assert(offsetof(LoaderRequest<TraitsX86>, status_slot) == 0x0C);
static_assert(offsetof(LoaderRequest<TraitsX86>, result_slot) == 0x10);
static_assert(offsetof(LoaderRequest<TraitsX86>, path_ptr) == kLoaderReqPathX86);
static_assert(offsetof(LoaderRequest<TraitsX86>, status_slot) == kLoaderReqStatusX86);
static_assert(offsetof(LoaderRequest<TraitsX86>, result_slot) == kLoaderReqResultX86);

}  // namespace vein::codegen
