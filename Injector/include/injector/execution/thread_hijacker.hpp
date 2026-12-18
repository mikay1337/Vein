#pragma once

#include "executor.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/shellcode/execution/thread_hijack.hpp"
#include "injector/core/shellcode.hpp"

namespace insomnia::injector
{
  template <>
  struct Executor<ExecutionType::ThreadHijack>
  {
    static constexpr uint32_t kProcessAccess = PROCESS_SUSPEND_RESUME | PROCESS_QUERY_INFORMATION;

    static auto execute(HANDLE process, void* start_routine, void* argument)
    {
      auto pid = GetProcessId(process);

      auto proc_snap = ProcessesSnapshot::create();

      if (!proc_snap->set_process(pid))
      {
        return false;
      }

      DWORD current_thread_id = GetCurrentThreadId();

      for (auto* thread = proc_snap->thread_first(); thread != nullptr; thread = proc_snap->thread_next())
      {
        if (proc_snap->get_current_thread_id() == current_thread_id)
          continue;
        if (thread->WaitReason == KWAIT_REASON::WrQueue)
          continue;
        if (thread->ThreadState != KTHREAD_STATE::Running)
          continue;

        break;
      }

      UniqueHandle hThread(
          nt::api::open_thread(proc_snap->get_current_thread()->ClientId,
                               THREAD_SET_CONTEXT | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME));
      if (hThread == nullptr)
        return false;

      if (nt::api::suspend_thread(hThread.get()) == (DWORD)-1)
        return false;

      CONTEXT OldContext{};
      OldContext.ContextFlags = CONTEXT_CONTROL;

      if (not nt::api::get_thread_context(hThread.get(), &OldContext))
      {
        nt::api::resume_thread(hThread.get());
        return false;
      }

      ExecutionContext ctx{.state = ExecutionState::ExecutionPending,
                           .result = nullptr,
                           .win32_error = 0,
                           .fake_thread_id = 0,
                           .original_address = OldContext.Rip,
                           .shellcode_entry = start_routine,
                           .argument = argument};

      auto shellcode = Shellcode::build<shellcode::ThreadHijackModule>(process, ctx);

      OldContext.Rip = shellcode->entry_point<DWORD64>();

      if (not nt::api::set_thread_context(hThread.get(), &OldContext))
      {
        nt::api::resume_thread(hThread.get());
        return false;
      }

      if (nt::api::resume_thread(hThread.get()) == (DWORD)-1)
      {
        nt::api::resume_thread(hThread.get());
        return false;
      }

      while (true)
      {
        ExecutionContext result_ctx{};
        
        nt::api::read_process_memory(process, shellcode->symbol_address<"ExecutionContext">(), &result_ctx,
                                     sizeof(result_ctx));

        if (result_ctx.state == ExecutionState::ExecutionFinished)
          break;
        Sleep(50);
      }

      return true;
    }
  };
}  // namespace insomnia::injector