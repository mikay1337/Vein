#pragma once

#include <chrono>
#include <cstdint>

namespace vein {

struct Options
{
  std::chrono::milliseconds timeout{5000};
  // Reserved option flags (implemented incrementally):
  //  erase_header, fake_header, unlink_peb, fake_thread_id,
  //  scramble_dll_name, load_dll_copy, hide_thread_from_debugger, ...
  std::uint32_t flags{0};
};

}  // namespace vein
