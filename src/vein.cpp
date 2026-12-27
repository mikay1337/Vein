#include <vein/vein.hpp>

#include <utility>

#include "injection_host.hpp"
#include "vein/process/memory.hpp"
#include "vein/remote/engine.hpp"

namespace vein
{

static auto inject_impl(Process& process, const Image& image, InjectionType method, ExecutionType executor,
                        const Options& options) -> Result<InjectionResult>;

auto inject(const InjectionParam& param) -> Result<InjectionResult>
{
  const InjectionOptions options = param.options_view();
  const InjectionType method = param.resolved_method();
  const ExecutionType executor = param.resolved_execution();

  if (param.process != nullptr)
    return inject_impl(*param.process, param.image, method, executor, options);

  if (param.pid == 0)
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument, "InjectionParam needs either .pid or .process");
  auto opened = Process::open(param.pid);
  if (!opened)
    return Result<InjectionResult>::err(opened.error());
  return inject_impl(opened.value(), param.image, method, executor, options);
}

static auto inject_impl(Process& process, const Image& image, InjectionType method, ExecutionType executor,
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
  if (options.manual_map_metadata_bytes != 0 && method != InjectionType::ManualMap)
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument,
                                        "Options.manual_map_metadata_bytes is only valid for ManualMap");
  if (image_arch == Arch::Unknown)
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "image arch unknown");
  if (target_arch == Arch::Unknown)
    return Result<InjectionResult>::err(ErrorCode::Unsupported, "target arch unknown");
  if (image_arch != target_arch)
    return Result<InjectionResult>::err(ErrorCode::ArchMismatch, "image arch does not match target process arch");

  if (executor == ExecutionType::ThreadHijack && target_arch == Arch::X64 && !remote::hijack_supported_on_this_host())
  {
    return Result<InjectionResult>::err(ErrorCode::UnsupportedCrossBitness,
                                        "ThreadHijack from x86 host to x64 target is not supported");
  }

  if (!image.is_dll())
    return Result<InjectionResult>::err(ErrorCode::InvalidImage, "image is not a DLL");
  VEIN_LOG_DEBUG("inject: validation passed (image={}, target={}, method={})", static_cast<int>(image.arch()),
                 static_cast<int>(target_arch), static_cast<int>(method));

  const remote::ExecutionMethod exec_method = executor == ExecutionType::ThreadHijack
                                                  ? remote::ExecutionMethod::ThreadHijack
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

auto InjectionBuilder::pid(std::uint32_t value) -> InjectionBuilder&
{
  param_.pid = value;
  param_.process = nullptr;
  return *this;
}

auto InjectionBuilder::process(Process& value) -> InjectionBuilder&
{
  param_.process = &value;
  param_.pid = 0;
  return *this;
}

auto InjectionBuilder::image(const Image& value) -> InjectionBuilder&
{
  param_.image = value;
  return *this;
}

auto InjectionBuilder::method(InjectionType value) -> InjectionBuilder&
{
  param_.method = value;
  param_.injection_type.reset();
  return *this;
}

auto InjectionBuilder::execution_type(ExecutionType value) -> InjectionBuilder&
{
  param_.execution_type = value;
  return *this;
}

auto InjectionBuilder::timeout(std::chrono::milliseconds value) -> InjectionBuilder&
{
  param_.timeout = value;
  return *this;
}

auto InjectionBuilder::user_data(std::uintptr_t value) -> InjectionBuilder&
{
  param_.user_data = value;
  return *this;
}

auto InjectionBuilder::options(OptionsType value) -> InjectionBuilder&
{
  param_.options = value;
  return *this;
}

auto InjectionBuilder::load_flags(std::uint32_t value) -> InjectionBuilder&
{
  param_.load_flags = value;
  return *this;
}

auto InjectionBuilder::manual_map_metadata_bytes(std::size_t value) -> InjectionBuilder&
{
  param_.manual_map_metadata_bytes = value;
  return *this;
}

auto InjectionBuilder::log(LogFn callback, void* context) -> InjectionBuilder&
{
  param_.log = std::move(callback);
  param_.log_context = context;
  return *this;
}

auto InjectionBuilder::inject() const -> Result<InjectionResult>
{
  return vein::inject(param_);
}

auto release_image(Process& process, InjectionResult& result) -> Result<void>
{
  if (result.remote_alloc_base == 0)
    return Result<void>::err(ErrorCode::InvalidArgument, "result owns no remote allocation");
  // M9 C3/C4: target-side references into the image (imports, exception table,
  // loader TLS node) are undone first; a result without the published gate
  // fields for them is refused instead of unmapping a registered image.
  return detail::release_manual_map_image(process, result);
}

}  // namespace vein
