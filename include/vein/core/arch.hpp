#pragma once

#include <cstdint>

namespace vein {

enum class Arch : std::uint8_t
{
  Unknown = 0,
  X86 = 1,
  X64 = 2,
};

}  // namespace vein
