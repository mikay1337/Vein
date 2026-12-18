#pragma once
#include <cstdint>

#include "../utility/utility.hpp"
#include "InsomniaCore/nt/api.hpp"
#include "injector/core/types.hpp"

namespace insomnia::injector
{

enum class ExecutionState : std::uint8_t
  {
    ExecutionPending,
    Executing,
    ExecutionFinished,
  };

  struct ExecutionContext
  {
    ExecutionState state;
    void* result;
    DWORD win32_error{0};
    int fake_thread_id{0};
    std::uintptr_t original_address;
    void* shellcode_entry;
    void* argument{nullptr};
  };

  template <ExecutionType T>
  struct Executor;
  
}  // namespace insomnia::injector