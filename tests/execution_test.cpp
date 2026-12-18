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
  run("test_timeout", &test_timeout);
  if (!ok)
  {
    std::fprintf(stderr, "execution_test FAILED\n");
    return 1;
  }
  std::fprintf(stdout, "execution_test OK\n");
  return 0;
}
