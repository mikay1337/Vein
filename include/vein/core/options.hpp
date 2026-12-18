#pragma once

#include <chrono>
#include <cstdint>

namespace vein {

struct Options
{
  std::chrono::milliseconds timeout{5000};
  // ManualMap: lpReserved passed to DllMain (DLL_PROCESS_ATTACH) and to TLS
  // callbacks' Reserved parameter is always nullptr (loader behaviour).
  std::uintptr_t dllmain_reserved{0};
  // Reserved option flags (future: erase_header, fake_header, unlink_peb,
  // fake_thread_id, scramble_dll_name, load_dll_copy,
  // hide_thread_from_debugger, ...). No bits are defined yet; inject()
  // rejects any non-zero value with ErrorCode::Unsupported so unknown
  // options fail loudly instead of being silently ignored.
  std::uint32_t flags{0};

  // LoadLibraryExW (InjectionType::LoadLibraryExW): dwFlags passed to
  // LoadLibraryExW (LOAD_LIBRARY_* / DONT_RESOLVE_DLL_REFERENCES, see
  // vein.hpp). Ignored by other injection methods. Unknown bits are
  // rejected with ErrorCode::InvalidArgument.
  std::uint32_t load_flags{0};

  // ManualMap: place the mapped image at alloc_base + image_shift. The value
  // is in bytes, default 0 (disabled), rounded up to the allocation
  // granularity (0x10000). Values above 16 MiB (after rounding) or that
  // overflow shift + SizeOfImage are rejected with ErrorCode::InvalidArgument.
  // Shifted images always use a private allocation (never a section view).
  // Ignored by other injection methods.
  std::uint32_t image_shift{0};
};

}  // namespace vein
