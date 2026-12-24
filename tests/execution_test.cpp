#include <Windows.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <thread>

#include "vein/core/arch.hpp"
#include "vein/core/options.hpp"
#include "vein/process/process.hpp"
#include "vein/remote/engine.hpp"
#include "vein/remote/thread_select.hpp"

// M3 integration test: runs the remote execution engine against THIS process
// (self-injection). The "routine" under test is a local function; its address
// is valid in the remote (=self) address space.

namespace
{

void* WINAPI test_routine(void* arg)
{
  return reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(arg) + 1);
}

void* WINAPI slow_routine(void* /*arg*/)
{
  ::Sleep(60000);
  return nullptr;
}

std::atomic<bool> g_stop{false};

DWORD WINAPI sleeper_thread(void* /*unused*/)
{
  // User-mode spin (not a kernel wait) so the hijack target is running
  // user code -- the canonical hijack victim shape.
  volatile std::uint32_t sink = 0;
  while (!g_stop.load())
  {
    ++sink;
  }
  return sink;
}

#if defined(_M_X64)
constexpr vein::Arch kHostArch = vein::Arch::X64;
#else
constexpr vein::Arch kHostArch = vein::Arch::X86;
#endif

bool test_thread_create()
{
  auto process = vein::Process::open(::GetCurrentProcessId());
  if (!process)
  {
    std::fprintf(stderr, "  open self failed: %s\n", process.error().message.c_str());
    return false;
  }
  vein::remote::RemoteExecutor executor(process.value());
  vein::Options options{};
  options.timeout = std::chrono::milliseconds(5000);
  auto outcome = executor.execute(vein::remote::ExecutionMethod::NtCreateThreadEx, kHostArch,
                                  reinterpret_cast<std::uint64_t>(&test_routine), 0x1234, options);
  if (!outcome)
  {
    std::fprintf(stderr, "  NtCreateThreadEx execute failed: %s (nt=0x%x)\n",
                 outcome.error().message.c_str(), static_cast<unsigned>(outcome.error().nt_status));
    return false;
  }
  if (outcome.value().result != 0x1235)
  {
    std::fprintf(stderr, "  wrong result: 0x%llx (expected 0x1235)\n",
                 static_cast<unsigned long long>(outcome.value().result));
    return false;
  }
  return true;
}

bool test_thread_hijack()
{
  HANDLE sleeper = ::CreateThread(nullptr, 0, &sleeper_thread, nullptr, 0, nullptr);
  if (sleeper == nullptr)
    return false;
  // Let the sleeper settle into its wait loop.
  std::this_thread::sleep_for(std::chrono::milliseconds(150));

  bool ok = false;
  auto process = vein::Process::open(::GetCurrentProcessId());
  if (process)
  {
    vein::remote::RemoteExecutor executor(process.value());
    vein::Options options{};
    options.timeout = std::chrono::milliseconds(5000);
    auto outcome = executor.execute(vein::remote::ExecutionMethod::ThreadHijack, kHostArch,
                                    reinterpret_cast<std::uint64_t>(&test_routine), 0x2222, options);
    if (!outcome)
    {
      std::fprintf(stderr, "  ThreadHijack execute failed: %s (nt=0x%x)\n",
                   outcome.error().message.c_str(), static_cast<unsigned>(outcome.error().nt_status));
    }
    else if (outcome.value().result != 0x2223)
    {
      std::fprintf(stderr, "  wrong hijack result: 0x%llx (expected 0x2223)\n",
                   static_cast<unsigned long long>(outcome.value().result));
    }
    else
    {
      ok = true;
    }
  }

  g_stop.store(true);
  ::WaitForSingleObject(sleeper, 5000);
  ::CloseHandle(sleeper);
  return ok;
}

// C5 (P1-4): the thread-selection policy is pure, so its contract (never
// accept an already-suspended thread, rank user code first) is pinned here
// without racing a live thread.
bool test_thread_select_policy()
{
  using namespace vein::remote::detail;
  bool ok = true;
  auto expect = [&ok](bool cond, const char* what) {
    if (!cond)
    {
      std::fprintf(stderr, "  policy FAIL: %s\n", what);
      ok = false;
    }
  };
  expect(accept_hijack_candidate(0), "accepts a thread with suspend count 0");
  expect(!accept_hijack_candidate(1), "rejects a thread already suspended (count 1)");
  expect(!accept_hijack_candidate(2), "rejects a thread suspended twice");

  const auto running = hijack_candidate_score(kThreadRunning, 0, 0x1000);
  const auto ready = hijack_candidate_score(kThreadReady, 0, 0x1000);
  const auto wait_user = hijack_candidate_score(kThreadWaiting, kWaitWrUserRequest, 0x1000);
  const auto wait_kernel = hijack_candidate_score(kThreadWaiting, 9, 0x1000);
  expect(running > ready && ready > wait_user && wait_user > wait_kernel, "running > ready > user wait > kernel wait");
  expect(hijack_candidate_score(kThreadWaiting, kWaitSuspended, 0x1000) == 0, "suspended scores 0");
  expect(hijack_candidate_score(kThreadWaiting, kWaitWrSuspended, 0x1000) == 0, "wr-suspended scores 0");
  expect(hijack_candidate_score(kThreadTerminated, 0, 0x1000) == 0, "terminated scores 0");
  expect(hijack_candidate_score(kThreadRunning, 0, 0x1000) > hijack_candidate_score(kThreadRunning, 0, 0),
         "start address breaks ties");

  expect(is_executable_protect(PAGE_EXECUTE_READ), "RX executes");
  expect(is_executable_protect(PAGE_EXECUTE_READWRITE), "RWX executes");
  expect(!is_executable_protect(PAGE_READONLY), "RO does not execute");
  expect(!is_executable_protect(PAGE_READWRITE), "RW does not execute");
  expect(!is_executable_protect(PAGE_EXECUTE_READ | PAGE_GUARD), "guard page is rejected");
  return ok;
}

// C5 (P1-4): a pre-suspended thread must be left alone. The hijack resumes
// exactly once, so picking it would leave it suspended forever; the test
// checks the injection still succeeds on a live thread and that the victim's
// suspend count is exactly what CREATE_SUSPENDED left.
bool test_hijack_keeps_suspended_thread()
{
  g_stop.store(false);
  HANDLE victim = ::CreateThread(nullptr, 0, &sleeper_thread, nullptr, CREATE_SUSPENDED, nullptr);
  if (victim == nullptr)
    return false;
  HANDLE spinner = ::CreateThread(nullptr, 0, &sleeper_thread, nullptr, 0, nullptr);
  if (spinner == nullptr)
  {
    ::ResumeThread(victim);
    ::WaitForSingleObject(victim, 5000);
    ::CloseHandle(victim);
    return false;
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(150));

  bool ok = false;
  auto process = vein::Process::open(::GetCurrentProcessId());
  if (process)
  {
    vein::remote::RemoteExecutor executor(process.value());
    vein::Options options{};
    options.timeout = std::chrono::milliseconds(5000);
    auto outcome = executor.execute(vein::remote::ExecutionMethod::ThreadHijack, kHostArch,
                                    reinterpret_cast<std::uint64_t>(&test_routine), 0x3333, options);
    ok = outcome.success() && outcome.value().result == 0x3334;
  }
  const DWORD previous = ::ResumeThread(victim);
  if (previous != 1)
    std::fprintf(stderr, "  victim suspend count changed: %lu (expected 1)\n", previous);
  ok = ok && previous == 1;
  g_stop.store(true);
  ::WaitForSingleObject(spinner, 5000);
  ::CloseHandle(spinner);
  ::WaitForSingleObject(victim, 5000);
  ::CloseHandle(victim);
  return ok;
}

bool test_timeout()
{
  auto process = vein::Process::open(::GetCurrentProcessId());
  if (!process)
    return false;
  vein::remote::RemoteExecutor executor(process.value());
  vein::Options options{};
  options.timeout = std::chrono::milliseconds(400);
  auto outcome = executor.execute(vein::remote::ExecutionMethod::NtCreateThreadEx, kHostArch,
                                  reinterpret_cast<std::uint64_t>(&slow_routine), 0, options);
  if (outcome)
  {
    std::fprintf(stderr, "  expected Timeout, got success\n");
    return false;
  }
  if (outcome.error().code != vein::ErrorCode::Timeout)
  {
    std::fprintf(stderr, "  expected Timeout code, got %u (%s)\n",
                 static_cast<unsigned>(outcome.error().code), outcome.error().message.c_str());
    return false;
  }
  return true;
}

}  // namespace

int main()
{
  bool ok = true;
  auto run = [&ok](const char* name, bool (*fn)()) {
    const bool passed = fn();
    std::fprintf(stderr, "%s: %s\n", name, passed ? "PASS" : "FAIL");
    ok &= passed;
  };
  run("test_nt_create_thread_ex", &test_thread_create);
  run("test_thread_hijack", &test_thread_hijack);
  run("test_thread_select_policy", &test_thread_select_policy);
  run("test_hijack_keeps_suspended_thread", &test_hijack_keeps_suspended_thread);
  run("test_timeout", &test_timeout);
  if (!ok)
  {
    std::fprintf(stderr, "execution_test FAILED\n");
    return 1;
  }
  std::fprintf(stdout, "execution_test OK\n");
  return 0;
}
