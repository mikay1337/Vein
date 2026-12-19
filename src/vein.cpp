#include <vein/vein.hpp>

#include "injection_host.hpp"
#include "vein/process/memory.hpp"
#include "vein/remote/engine.hpp"

namespace vein
{

auto inject(std::uint32_t pid, const Image& image, InjectionType method, ExecutionType executor,
            const Options& options) -> Result<InjectionResult>
{
  auto opened = Process::open(pid);
  if (!opened)
    return Result<InjectionResult>::err(opened.error());
  return inject(opened.value(), image, method, executor, options);
}

auto inject(Process& process, const Image& image, InjectionType method, ExecutionType executor,
            const Options& options) -> Result<InjectionResult>
{
  const Arch image_arch = image.arch();
  const Arch target_arch = process.arch();

  if (options.flags != 0)
    return Result<InjectionResult>::err(ErrorCode::Unsupported,
                                        "unknown Options.flags bits set (no option flags are defined yet)");
  if (options.load_flags & ~0x0000FE7Fu)
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument,
                                        "unknown Options.load_flags bits set (not a LOAD_LIBRARY_* flag)");
  if (options.timeout.count() < 0)
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument, "Options.timeout must be non-negative");
  if (options.image_shift != 0)
  {
    constexpr std::uint64_t kAllocGranularity = 0x10000ull;
    constexpr std::uint64_t kMaxImageShift = 16ull << 20;  // 16 MiB
    const std::uint64_t rounded = (static_cast<std::uint64_t>(options.image_shift) + kAllocGranularity - 1) &
                                  ~(kAllocGranularity - 1);
    if (rounded > kMaxImageShift)
      return Result<InjectionResult>::err(ErrorCode::InvalidArgument,
                                          "Options.image_shift too large (max 16 MiB after 64 KiB rounding)");
  }

  if (image_arch == Arch::Unknown)
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "image arch unknown");
  if (target_arch == Arch::Unknown)
    return Result<InjectionResult>::err(ErrorCode::Unsupported, "target arch unknown");
  if (image_arch != target_arch)
    return Result<InjectionResult>::err(ErrorCode::ArchMismatch,
                                        "image arch does not match target process arch");

  if (executor == ExecutionType::ThreadHijack && target_arch == Arch::X64 &&
      !remote::hijack_supported_on_this_host())
  {
    return Result<InjectionResult>::err(ErrorCode::UnsupportedCrossBitness,
                                       "ThreadHijack from x86 host to x64 target is not supported");
  }

  if (!image.is_dll())
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "image is not a DLL");

  const remote::ExecutionMethod exec_method =
      executor == ExecutionType::ThreadHijack ? remote::ExecutionMethod::ThreadHijack
                                               : remote::ExecutionMethod::NtCreateThreadEx;
  switch (method)
  {
    case InjectionType::LoadLibraryX:
      return detail::inject_load_library(process, image, exec_method, options);
    case InjectionType::ManualMap:
      return detail::inject_manual_map(process, image, exec_method, options);
    case InjectionType::LoadLibraryExW:
      return detail::inject_loader(process, image, detail::LoaderKind::LoadLibraryExW, exec_method, options);
    case InjectionType::LdrLoadDll:
      return detail::inject_loader(process, image, detail::LoaderKind::LdrLoadDll, exec_method, options);
    case InjectionType::LdrpLoadDll:
    case InjectionType::LdrpLoadDllInternal:
      // Internal ntdll loader entry points are not exported; locating them
      // requires a per-build pattern scan gated on the target ntdll
      // TimeDateStamp. Until that resolver exists these variants fail
      // explicitly instead of guessing an address.
      return Result<InjectionResult>::err(
          ErrorCode::Unsupported,
          "internal ntdll loader API is not resolvable on this build (per-build scan gate not implemented)");
    default:
      return Result<InjectionResult>::err(ErrorCode::InvalidArgument, "unknown InjectionType");
  }
}

auto release_image(Process& process, const InjectionResult& result) -> Result<void>
{
  if (result.remote_alloc_base == 0)
    return Result<void>::err(ErrorCode::InvalidArgument, "result owns no remote allocation");
  if (result.loader_tls_owned)
    return Result<void>::err(
        ErrorCode::Unsupported,
        "loader-owned TLS: image is linked in the target loader lists; rollback is deferred");
  RemoteMemory mem(process);
  if (result.remote_alloc_kind == RemoteAllocKind::SectionView)
    return mem.unmap_view(result.remote_alloc_base);
  return mem.free(result.remote_alloc_base);
}

}  // namespace vein
