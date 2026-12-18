#pragma once

#include "executor.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/core/shellcode.hpp"
#include "injector/shellcode/execution/nt_create_thread_ex.hpp"

namespace insomnia::injector
{

  template <>
  struct Executor<ExecutionType::NtCreateThreadEx>
  {
    static constexpr auto kProcessAccess = PROCESS_CREATE_THREAD;

    static auto execute(HANDLE process, void* start_routine, void* argument) -> bool
    {
      ExecutionContext ctx{.state = ExecutionState::ExecutionPending,
                           .result = nullptr,
                           .win32_error = 0 ,
                           .fake_thread_id = 0,
                           .original_address = 0,
                           .shellcode_entry = start_routine,
                           .argument = argument};

      //builder.emit_module<shellcode::NtCreateThreadExModule>(ctx);
      //builder.finalize();
      //auto shellcode = builder.make_shellcode(process);

      //auto start = shellcode->symbol_address<LPTHREAD_START_ROUTINE>(shellcode::NtCreateThreadExModule::name());

      auto shellcode = Shellcode::build<shellcode::NtCreateThreadExModule>(process, ctx);

      UniqueHandle hThread(nt::api::create_thread_ex(process, reinterpret_cast<LPTHREAD_START_ROUTINE>(shellcode->entry_point()),
          nullptr ));

      WaitForSingleObject(hThread.get(), INFINITE);

      return hThread != nullptr;
    }
  };
}  // namespace insomnia::injector