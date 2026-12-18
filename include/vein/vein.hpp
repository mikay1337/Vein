#pragma once

#include <cstdint>

#include "vein/core/arch.hpp"
#include "vein/core/options.hpp"
#include "vein/core/result.hpp"
#include "vein/pe/image.hpp"
#include "vein/process/process.hpp"

namespace vein
{

enum class InjectionType : std::uint8_t
{
  LoadLibraryX = 0,
  ManualMap = 1,
};

enum class ExecutionType : std::uint8_t
{
  NtCreateThreadEx = 0,
  ThreadHijack = 1,
};

struct InjectionResult
{
  std::uint64_t image_base_or_module{0};
  std::int64_t module_result{0};
  std::uint32_t win32_error{0};
  std::uint32_t stage{0};
  bool timed_out{false};
  std::uintptr_t remote_alloc_base{0};
  std::size_t remote_alloc_size{0};
};

Result<InjectionResult> inject(std::uint32_t pid,
                               const Image& image,
                               InjectionType method,
                               ExecutionType executor,
                               const Options& options = {});

Result<InjectionResult> inject(Process& process,
                               const Image& image,
                               InjectionType method,
                               ExecutionType executor,
                               const Options& options = {});

}  // namespace vein
