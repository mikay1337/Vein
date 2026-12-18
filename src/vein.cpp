#include <vein/vein.hpp>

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
  (void)options;
  (void)method;
  (void)executor;
  const Arch image_arch = image.arch();
  const Arch target_arch = process.arch();

  if (image_arch == Arch::Unknown)
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "image arch unknown");
  if (target_arch == Arch::Unknown)
    return Result<InjectionResult>::err(ErrorCode::Unsupported, "target arch unknown");
  if (image_arch != target_arch)
    return Result<InjectionResult>::err(ErrorCode::ArchMismatch,
                                        "image arch does not match target process arch");

  if (executor == ExecutionType::ThreadHijack && target_arch == Arch::X64 &&
      sizeof(void*) == sizeof(std::uint32_t))
  {
    return Result<InjectionResult>::err(ErrorCode::UnsupportedCrossBitness,
                                       "ThreadHijack from x86 host to x64 target is not supported");
  }

  // Engine implementation (codegen + remote stubs) lands in M2-M4.
  return Result<InjectionResult>::err(
      ErrorCode::Unsupported, "injection engine not implemented yet (M0 scaffold)");
}

}  // namespace vein
