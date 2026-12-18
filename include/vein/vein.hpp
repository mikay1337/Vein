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

// On success: union of the per-method outputs. `image_base_or_module` is
// the mapped base (ManualMap) or the HMODULE returned by LoadLibraryW
// (LoadLibraryX). `module_result` is DllMain's raw BOOL return (ManualMap)
// or, for LoadLibraryX, the same HMODULE as `image_base_or_module`.
// `stage` is the final MapStage reached (ManualMap); MapStage::None for
// LoadLibraryX. `remote_alloc_*` describes the target allocation this
// result owns: the mapped image (ManualMap, still allocated) or the
// already-freed path buffer (LoadLibraryX, reported for diagnostics only).
// On failure the caller gets Result::err(Error) instead; Error.stage carries
// the ManualMap stage (MapStage::None when not applicable), Error.nt_status
// the shellcode-written NTSTATUS, and Error.win32_error the target-side
// LastError captured by the execution stub when available.
struct InjectionResult
{
  std::uint64_t image_base_or_module{0};  // mapped base (ManualMap) / HMODULE (LoadLibraryX)
  std::int64_t module_result{0};          // DllMain BOOL raw value (ManualMap), HMODULE (LoadLibraryX)
  std::uint32_t win32_error{0};
  MapStage stage{MapStage::None};  // final MapStage reached (ManualMap)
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
