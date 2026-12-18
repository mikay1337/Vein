#pragma once

#include <cstdint>

#include "vein/core/arch.hpp"
#include "vein/core/options.hpp"
#include "vein/core/result.hpp"
#include "vein/pe/image.hpp"
#include "vein/process/process.hpp"
#include "vein/remote/engine.hpp"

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
  std::uint64_t image_base_or_module{0};  // mapped base (ManualMap) / HMODULE (LoadLibraryX)
  std::int64_t module_result{0};          // DllMain BOOL raw value (ManualMap), HMODULE (LoadLibraryX)
  std::uint32_t win32_error{0};
  std::uint32_t stage{0};  // final MapStage reached (ManualMap); 0 for LoadLibraryX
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

// Internal host-side staging (src/injection_host.cpp). Used by the facade
// above; not part of the stable public API surface.
namespace vein::detail
{

auto inject_load_library(Process& process, const Image& image, remote::ExecutionMethod method,
                         const Options& options) -> Result<InjectionResult>;
auto inject_manual_map(Process& process, const Image& image, remote::ExecutionMethod method,
                       const Options& options) -> Result<InjectionResult>;

}  // namespace vein::detail
