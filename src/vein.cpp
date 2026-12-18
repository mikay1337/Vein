#include <vein/vein.hpp>

#include "injection_host.hpp"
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
                                        "unknown Options.flags bits set (no option flags are defined in v1)");
  if (options.timeout.count() < 0)
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument, "Options.timeout must be non-negative");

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
  if (method == InjectionType::LoadLibraryX)
    return detail::inject_load_library(process, image, exec_method, options);
  return detail::inject_manual_map(process, image, exec_method, options);
}

}  // namespace vein
