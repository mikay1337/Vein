#pragma once

// Internal host-side staging entry points (injection_host.cpp), used only by
// the vein::inject facade in vein.cpp. Not part of the stable public API
// surface; deliberately kept out of vein/vein.hpp so consumers of the
// single public include do not pull in the remote engine headers.

#include "vein/core/options.hpp"
#include "vein/core/result.hpp"
#include "vein/pe/image.hpp"
#include "vein/process/memory.hpp"
#include "vein/process/process.hpp"
#include "vein/remote/engine.hpp"
#include "vein/vein.hpp"  // InjectionResult

namespace vein::detail
{

auto inject_load_library(Process& process, const Image& image, remote::ExecutionMethod method, const Options& options)
    -> Result<InjectionResult>;
auto inject_manual_map(Process& process, const Image& image, remote::ExecutionMethod method, const Options& options)
    -> Result<InjectionResult>;

enum class LoaderKind : std::uint8_t
{
  LoadLibraryExW = 0,  // kernel32 LoadLibraryExW(path, nullptr, options.load_flags)
  LdrLoadDll = 1,      // ntdll LdrLoadDll(nullptr, 0, &unicode_string, &base)
};
auto inject_loader(Process& process, const Image& image, LoaderKind kind, remote::ExecutionMethod method,
                   const Options& options) -> Result<InjectionResult>;

// M9 C3/C4: unload a ManualMap image (imports/exception table, loader-owned TLS
// node, dummy entry) and then release its allocation. Used by
// vein::release_image for every ManualMap result.
auto release_manual_map_image(Process& process, InjectionResult& result) -> Result<void>;

// M9 C4 (P1-3): applies the host-side Cleanup outcome to an already mapped
// result. A cleanup failure is reported on the result (stage == Cleanup plus
// `cleanup_error`) instead of being turned into an error that would drop the
// only address able to release the image.
auto apply_cleanup_outcome(InjectionResult result, const Result<void>& cleanup) -> InjectionResult;

// M9 audit follow-up (#2): owns one host-side remote allocation for the duration
// of an injection attempt. Early error paths must release the result slot and
// unload bookkeeping block; this guard frees them on scope exit unless ownership
// was transferred with release() or deliberately abandoned (timeout: the target
// stub may still touch the block).
struct ScopedRemoteAllocation
{
  const RemoteMemory& mem;
  std::uintptr_t base{0};
  bool owned{false};

  explicit ScopedRemoteAllocation(const RemoteMemory& memory) noexcept : mem(memory)
  {
  }

  ~ScopedRemoteAllocation()
  {
    reset();
  }

  ScopedRemoteAllocation(const ScopedRemoteAllocation&) = delete;
  auto operator=(const ScopedRemoteAllocation&) -> ScopedRemoteAllocation& = delete;

  // Takes ownership of `address` (freeing any previously owned block first).
  auto adopt(std::uintptr_t address) noexcept -> void
  {
    reset();
    base = address;
    owned = address != 0;
  }

  // Frees the block if still owned.
  auto reset() noexcept -> void
  {
    if (owned && base != 0)
      (void)mem.free(base);
    base = 0;
    owned = false;
  }

  // Disarms the guard without freeing: the block is intentionally leaked.
  auto abandon() noexcept -> void
  {
    base = 0;
    owned = false;
  }

  // Transfers ownership to the caller and returns the address.
  auto release() noexcept -> std::uintptr_t
  {
    owned = false;
    const auto address = base;
    base = 0;
    return address;
  }
};

}  // namespace vein::detail
