#pragma once

#include <chrono>
#include <cstdint>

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
  std::uint32_t thread_id{0};
  bool timed_out{false};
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
  explicit RemoteExecutor(Process& process) noexcept
      : process_(process), memory_(process)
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

 private:
  Process& process_;
  RemoteMemory memory_;
};

// True when the (x86 host -> x64 target) ThreadHijack combination must be
// rejected: the host cannot Get/Set a 64-bit thread context through the
// WOW64 APIs it can call. NtCreateThreadEx remains supported there.
auto hijack_supported_on_this_host() noexcept -> bool;

}  // namespace vein::remote
