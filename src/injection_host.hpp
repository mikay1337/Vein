#pragma once

// Internal host-side staging entry points (injection_host.cpp), used only by
// the vein::inject facade in vein.cpp. Not part of the stable public API
// surface; deliberately kept out of vein/vein.hpp so consumers of the
// single public include do not pull in the remote engine headers.

#include "vein/core/options.hpp"
#include "vein/core/result.hpp"
#include "vein/pe/image.hpp"
#include "vein/process/process.hpp"
#include "vein/remote/engine.hpp"
#include "vein/vein.hpp"  // InjectionResult

namespace vein::detail
{

auto inject_load_library(Process& process, const Image& image, remote::ExecutionMethod method,
                         const Options& options) -> Result<InjectionResult>;
auto inject_manual_map(Process& process, const Image& image, remote::ExecutionMethod method,
                       const Options& options) -> Result<InjectionResult>;

}  // namespace vein::detail
