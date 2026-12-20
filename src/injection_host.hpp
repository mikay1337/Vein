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

enum class LoaderKind : std::uint8_t
{
  LoadLibraryExW = 0,  // kernel32 LoadLibraryExW(path, nullptr, options.load_flags)
  LdrLoadDll = 1,      // ntdll LdrLoadDll(nullptr, 0, &unicode_string, &base)
};
auto inject_loader(Process& process, const Image& image, LoaderKind kind, remote::ExecutionMethod method,
                   const Options& options) -> Result<InjectionResult>;

// M9 C3: target-side rollback of a loader-owned TLS node, then release of the
// dummy entry + image allocation. Used by vein::release_image for results with
// loader_tls_owned set.
auto release_loader_owned_image(Process& process, const InjectionResult& result) -> Result<void>;

}  // namespace vein::detail
