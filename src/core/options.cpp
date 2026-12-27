#include "vein/core/options.hpp"

namespace vein
{

auto thread_log_sink() noexcept -> LogSink&
{
  thread_local LogSink sink{};
  return sink;
}

auto global_log_sink() noexcept -> LogSink&
{
  static LogSink sink{};
  return sink;
}

void set_global_log_sink(LogFn fn, void* context)
{
  global_log_sink() = LogSink{std::move(fn), context};
}

auto active_log_sink() noexcept -> LogSink&
{
  auto& scoped = thread_log_sink();
  if (scoped)
    return scoped;
  return global_log_sink();
}

auto log_active() noexcept -> bool
{
  return static_cast<bool>(active_log_sink());
}

ScopedLogSink::ScopedLogSink(LogFn fn, void* context) : previous_(thread_log_sink()), armed_(static_cast<bool>(fn))
{
  if (armed_)
    thread_log_sink() = LogSink{std::move(fn), context};
}

ScopedLogSink::~ScopedLogSink()
{
  if (armed_)
    thread_log_sink() = std::move(previous_);
}

void emit_log(LogLevel level, std::string_view message)
{
  auto& sink = active_log_sink();
  if (sink)
    sink.fn(level, message, sink.context);
}

}  // namespace vein
