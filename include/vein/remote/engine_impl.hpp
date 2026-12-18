#pragma once

// Internal bridge between the templated injection deploy (M4) and the
// type-erased engine implementation in engine.cpp. Not part of the stable
// public API surface, but kept header-only-visible because execute_injection
// is templated on the caller's module-emit lambda.

#include <functional>
#include <string_view>
#include <utility>

#include "vein/codegen/compiler.hpp"
#include "vein/codegen/traits.hpp"
#include "vein/core/arch.hpp"
#include "vein/core/options.hpp"
#include "vein/core/result.hpp"
#include "vein/remote/engine.hpp"

namespace vein::remote::detail
{

// Type-erased module emitter: receives a Compiler<Traits>* as void* plus the
// target arch so engine.cpp can dispatch it to the right instantiation.
using EmitFn = std::function<void(void* compiler, Arch arch)>;

auto execute_injection_impl(RemoteExecutor& executor, ExecutionMethod method, Arch target_arch,
                            const Options& options, EmitFn&& emit, RemoteExecutor::DeployHook&& hook,
                            std::string_view entry_symbol) -> Result<ExecutionOutcome>;

}  // namespace vein::remote::detail

namespace vein::remote
{

template <class Inject>
auto RemoteExecutor::execute_injection(ExecutionMethod method, Arch target_arch, const Options& options,
                                       Inject&& inject, DeployHook&& hook, std::string_view entry_symbol)
    -> Result<ExecutionOutcome>
{
  detail::EmitFn emit = [inject = std::forward<Inject>(inject)](void* compiler, Arch arch) mutable {
    if (arch == Arch::X86)
      inject(*static_cast<codegen::Compiler<codegen::TraitsX86>*>(compiler));
    else if (arch == Arch::X64)
      inject(*static_cast<codegen::Compiler<codegen::TraitsX64>*>(compiler));
  };
  return detail::execute_injection_impl(*this, method, target_arch, options, std::move(emit), std::move(hook),
                                        entry_symbol);
}

}  // namespace vein::remote
