#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <string_view>
#include <utility>

#include "vein/core/arch.hpp"
#include "vein/core/options.hpp"
#include "vein/core/result.hpp"
#include "vein/process/memory.hpp"
#include "vein/process/process.hpp"

namespace vein::remote
{

// Outcome of one executed stub (mirrors the remote context fields the stub
// writes back; host reads them after the Finished state is observed).
struct ExecutionOutcome
{
  std::uint64_t result{0};
  std::uint32_t win32_error{0};
  std::uint32_t stage{0};
  std::int32_t nt_status{0};  // shellcode-written failure NTSTATUS (ManualMap)
  std::uint32_t thread_id{0};
  bool timed_out{false};
  // Deployed stub location (valid until the engine frees it on return).
  std::uintptr_t stub_base{0};
  std::size_t stub_size{0};
};

enum class ExecutionMethod : std::uint8_t
{
  NtCreateThreadEx = 0,
  ThreadHijack = 1,
};

// ---------------------------------------------------------------------------
// RemoteExecutor: deploys a BasicExecution stub image, points it at the
// caller's routine+argument, runs it via NtCreateThreadEx or ThreadHijack,
// polls the remote context with a timeout, and frees the region ONLY after
// the executing thread no longer references the stub (Finished observed,
// thread handle signalled, or hijack RIP verified outside the region).
//
// Routine contract: `Ptr routine(Ptr argument)` with the TARGET calling
// convention (x64: Win64, x86: stdcall). BasicExecution writes the return
// value into context.result and the TEB LastErrorValue into win32_error
// before flipping state to Finished.
// ---------------------------------------------------------------------------
class RemoteExecutor
{
 public:
  explicit RemoteExecutor(Process& process) noexcept : process_(process), memory_(process)
  {
  }

  // Builds the execution stub image for `routine`/`argument` (absolute
  // TARGET addresses, may be 0 for M3 verification routines) and runs it.
  // Returns the populated outcome on success; on timeout the stub region is
  // intentionally LEFT ALLOCATED (documented leak-on-timeout: the thread may
  // still reference it) and the error carries timed_out semantics via the
  // error code Timeout with `out` left untouched.
  auto execute(ExecutionMethod method, Arch target_arch, std::uint64_t routine, std::uint64_t argument,
               const Options& options) -> Result<ExecutionOutcome>;

  // Same, with a custom entry point symbol offset inside the built image
  // (M4 injection stubs). The caller owns symbol selection; the engine
  // still deploys via the execution wrapper, so `entry_offset` must point
  // at a BasicExecution-compatible routine.
  auto execute(ExecutionMethod method, Arch target_arch, std::uint64_t routine, std::uint64_t argument,
               const Options& options, std::uint32_t entry_offset) -> Result<ExecutionOutcome>;

  // Context + layout handed to the deploy hook (M4). `context_address` is the
  // ABSOLUTE remote address of the ExecutionContext block (its stage /
  // nt_status slots are what injection shellcode writes back). `symbol_address`
  // resolves an emitted module/request symbol to its absolute remote address
  // (code symbols land in the RX page, data symbols - the embedded request
  // block - in the RW data page).
  struct DeployInfo
  {
    std::uintptr_t stub_base{0};
    std::uintptr_t context_address{0};
    std::function<std::uint64_t(std::string_view symbol)> symbol_address{};
  };

  // Injection-stub variant (M4): deploys the SAME built stub image but the
  // caller's routine is not patched into the context up front. Instead the
  // hook runs after deployment (before protect flips the code page to RX)
  // and must return the (routine, argument) pair to patch into the context -
  // by then absolute remote data addresses (wide path, ManualMapRequest) are
  // known. The deployer still emits the full stack (BasicExecution + entry
  // thunks + resolver modules injected by the caller via `inject_modules`),
  // so the M3 poll/free discipline applies unchanged to the injection stubs.
  using DeployHook = std::function<Result<std::pair<std::uint64_t, std::uint64_t>>(const DeployInfo& info)>;

  template <class Inject>
  auto execute_injection(ExecutionMethod method, Arch target_arch, const Options& options, Inject&& inject,
                         DeployHook&& hook, std::string_view entry_symbol) -> Result<ExecutionOutcome>;

  // Internal: used by detail::execute_injection_impl in engine.cpp.
  [[nodiscard]] auto process_handle_for_impl() -> Process&
  {
    return process_;
  }
  [[nodiscard]] auto memory_for_impl() const -> const RemoteMemory&
  {
    return memory_;
  }

 private:
  Process& process_;
  RemoteMemory memory_;
};

// True when the (x86 host -> x64 target) ThreadHijack combination must be
// rejected: the host cannot Get/Set a 64-bit thread context through the
// WOW64 APIs it can call. NtCreateThreadEx remains supported there.
auto hijack_supported_on_this_host() noexcept -> bool;

}  // namespace vein::remote
