#include <vein/vein.hpp>

#include "injection_host.hpp"
#include "vein/process/memory.hpp"
#include "vein/remote/engine.hpp"

namespace vein
{

auto inject(const InjectionParam& param) -> Result<InjectionResult>
{
  const InjectionOptions options = param.options_view();
  const InjectionType method = param.resolved_method();
  const ExecutionType executor = param.resolved_execution();

  if (param.process != nullptr)
    return inject(*param.process, param.image, method, executor, options);

  if (param.pid == 0)
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument,
                                        "InjectionParam needs either .pid or .process");
  return inject(param.pid, param.image, method, executor, options);
}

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
  const OptionBits option_bits = resolved_option_bits(options);

  // Scope the caller's user-defined log sink for this thread. Everything the
  // pipeline logs (here and in injection_host.cpp) goes through VEIN_LOG*().
  ScopedLogSink log_scope(options.log, options.log_context);
  VEIN_LOG("inject: validating image/target/options");
  if (option_bits & ~(kKnownOptionsMask | kUnsupportedOptionsMask))
    return Result<InjectionResult>::err(
        ErrorCode::Unsupported,
        "unknown Options.options bits set (not a defined Cloak/ThreadCreation/ManualMap option)");
  if (option_bits & kUnsupportedOptionsMask)
    return Result<InjectionResult>::err(
        ErrorCode::Unsupported,
        "Options.options requests a cloaking/thread-creation/LinkModule option not implemented yet");
  if (options.load_flags & ~0x0000FE7Fu)
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument,
                                        "unknown Options.load_flags bits set (not a LOAD_LIBRARY_* flag)");
  if (options.timeout.count() < 0)
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument, "Options.timeout must be non-negative");
  if (options.image_shift != 0)
  {
    if (!has_option(option_bits, ManualMapOptions::ShiftModuleBase))
      return Result<InjectionResult>::err(
          ErrorCode::InvalidArgument,
          "Options.image_shift requires ManualMapOptions::ShiftModuleBase (default on)");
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
  VEIN_LOG_DEBUG("inject: validation passed (image={}, target={}, method={})",
                 static_cast<int>(image.arch()), static_cast<int>(target_arch),
                 static_cast<int>(method));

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
  {
    // M9 C3: the loader TLS node must be unlinked in the target before the
    // image can be unmapped. A result without the published gate fields cannot
    // be rolled back safely, so refuse instead of unmapping a registered image.
    return detail::release_loader_owned_image(process, result);
  }
  RemoteMemory mem(process);
  if (result.remote_alloc_kind == RemoteAllocKind::SectionView)
    return mem.unmap_view(result.remote_alloc_base);
  return mem.free(result.remote_alloc_base);
}

}  // namespace vein
