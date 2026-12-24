#pragma once

// Thread-selection policy for ThreadHijack (M9 C5 / P1-4).
//
// run_hijack redirects a thread of the target and must put it back exactly as
// it found it. Two invariants are not negotiable:
//
//   * A thread that was ALREADY suspended must never be chosen: the engine
//     resumes exactly once, so a thread at suspend count >= 1 would stay
//     suspended forever after the redirect (the stub never runs) - a hang
//     disguised as a timeout. SuspendThread returns the previous count, which
//     is why the decision takes it.
//   * The instruction pointer must be committed executable memory. A RIP
//     sampled during a kernel transition can point outside user code;
//     redirecting it would corrupt the thread's return path.
//
// The decisions are pure functions so tests can pin them down without racing
// a live thread.

#include <Windows.h>

#include <cstdint>

namespace vein::remote::detail
{

// KTHREAD_STATE (ThreadState in SystemProcessInformation).
inline constexpr std::uint32_t kThreadInitialized = 0;
inline constexpr std::uint32_t kThreadReady = 1;
inline constexpr std::uint32_t kThreadRunning = 2;
inline constexpr std::uint32_t kThreadStandby = 3;
inline constexpr std::uint32_t kThreadTerminated = 4;
inline constexpr std::uint32_t kThreadWaiting = 5;
inline constexpr std::uint32_t kThreadTransition = 6;
inline constexpr std::uint32_t kThreadDeferredReady = 7;

// KWAIT_REASON values that matter for the ranking (subset).
inline constexpr std::uint32_t kWaitDelayExecution = 4;
inline constexpr std::uint32_t kWaitSuspended = 5;
inline constexpr std::uint32_t kWaitUserRequest = 6;
inline constexpr std::uint32_t kWaitWrSuspended = 12;
inline constexpr std::uint32_t kWaitWrUserRequest = 13;

// Decides whether a candidate that the caller just suspended is usable.
// `previous` is SuspendThread's return value (the count before this call).
// Only 0 is usable: exactly one ResumeThread must be able to wake it.
[[nodiscard]] constexpr auto accept_hijack_candidate(std::uint32_t previous) noexcept -> bool
{
  return previous == 0;
}

// Ranks a candidate: higher is better, 0 means "not a candidate".
// Threads executing user code rank highest, then user-mode waits, then
// threads in kernel waits (the redirect takes effect when they return to
// user mode), and suspended threads never qualify.
[[nodiscard]] constexpr auto hijack_candidate_score(std::uint32_t thread_state, std::uint32_t wait_reason,
                                                    std::uintptr_t start_address) noexcept -> int
{
  int score = 0;
  switch (thread_state)
  {
  case kThreadRunning:
    score = 50;
    break;
  case kThreadReady:
  case kThreadStandby:
  case kThreadDeferredReady:
    score = 40;
    break;
  case kThreadWaiting:
    if (wait_reason == kWaitSuspended || wait_reason == kWaitWrSuspended)
      return 0;  // someone else owns it: one resume could never wake it
    if (wait_reason == kWaitUserRequest || wait_reason == kWaitWrUserRequest)
      score = 30;
    else if (wait_reason == kWaitDelayExecution)
      score = 20;
    else
      score = 10;
    break;
  case kThreadTransition:
    score = 5;
    break;
  default:
    return 0;  // Initialized / Terminated
  }
  if (start_address != 0)
    ++score;  // tie-break: a real thread over a zeroed snapshot field
  return score;
}

// True when a VirtualQueryEx protection allows execution. Guard pages are
// rejected: probing one raises STATUS_GUARD_PAGE_VIOLATION.
[[nodiscard]] constexpr auto is_executable_protect(std::uint32_t protect) noexcept -> bool
{
  if ((protect & PAGE_GUARD) != 0 || (protect & PAGE_NOACCESS) != 0)
    return false;
  switch (protect & 0xFF)
  {
  case PAGE_EXECUTE:
  case PAGE_EXECUTE_READ:
  case PAGE_EXECUTE_READWRITE:
  case PAGE_EXECUTE_WRITECOPY:
    return true;
  default:
    return false;
  }
}

}  // namespace vein::remote::detail
