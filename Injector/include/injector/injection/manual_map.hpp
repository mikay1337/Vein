#pragma once

#include <memory>

#include "injection_type.hpp"
#include "injector/core/shellcode.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/core/types.hpp"
#include "injector/shellcode/injection/manual_map.hpp"

namespace insomnia::injector
{
  template <>
  struct InjectionMethod<InjectionType::ManualMap>
  {
    static auto build(HANDLE hProcess, DllFile file) -> std::unique_ptr<Shellcode>
    {
      InjectionContext ctx
      {
        .dll_file_ = std::move(file), 
        .user_data_ = nullptr
      };
      return Shellcode::build<shellcode::ManualMap>(hProcess, ctx);
    }
  };
}  // namespace insomnia::injector