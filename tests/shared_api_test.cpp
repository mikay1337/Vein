#include <Windows.h>

#include <cstdint>
#include <print>
#include <string_view>

#include "vein/core/options.hpp"
#include "vein/process/process.hpp"
#include "vein/vein.hpp"

namespace
{

int g_failures = 0;
int g_log_calls = 0;

void check(bool condition, const char* message)
{
  if (condition)
    std::println("  [ok] {}", message);
  else
  {
    std::println("  [FAIL] {}", message);
    ++g_failures;
  }
}

}  // namespace

auto main() -> int
{
  auto process = vein::Process::open(::GetCurrentProcessId());
  check(process.success(), "Process::open links and runs through the Vein DLL");

  const auto builder_result = vein::InjectionBuilder{}.pid(0).inject();
  check(!builder_result.success() && builder_result.error().code == vein::ErrorCode::InvalidArgument,
        "InjectionBuilder methods and inject() cross the Vein DLL boundary");

  vein::set_global_log_sink(
      [](vein::LogLevel, std::string_view, void* context) {
        ++*static_cast<int*>(context);
      },
      &g_log_calls);
  check(vein::log_active(), "global logging state is shared with the Vein DLL");
  vein::emit_log(vein::LogLevel::Info, "shared-library log callback test");
  check(g_log_calls == 1, "logging callback crosses the DLL boundary");
  vein::set_global_log_sink({}, nullptr);
  check(!vein::log_active(), "global log sink can be cleared across the DLL boundary");

  if (g_failures == 0)
  {
    std::println("shared_api_test: OK");
    return 0;
  }
  std::println("shared_api_test: FAILED ({})", g_failures);
  return 1;
}
