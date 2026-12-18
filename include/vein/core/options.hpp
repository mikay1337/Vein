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
  // hide_thread_from_debugger, ...). No bits are defined in v1; inject()
  // rejects any non-zero value with ErrorCode::Unsupported so unknown
  // options fail loudly instead of being silently ignored.
  std::uint32_t flags{0};
};

}  // namespace vein
