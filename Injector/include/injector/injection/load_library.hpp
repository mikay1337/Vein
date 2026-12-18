#pragma once

#include <memory>
#include "injection_type.hpp"
#include "injector/core/dll_file.hpp"
#include "injector/core/shellcode.hpp"
#include "injector/core/shellcode_compiler.hpp"
#include "injector/core/types.hpp"
#include "injector/shellcode/injection/load_library.hpp"

namespace insomnia::injector
{
    template<>
    struct InjectionMethod<InjectionType::LoadLibraryX>
    {
      static auto build(HANDLE hProcess, DllFile file) -> std::unique_ptr<Shellcode>
      {
          InjectionContext ctx{
            .dll_file_ = std::move(file)
          };
          return Shellcode::build<shellcode::LoadLibraryModule>(hProcess, ctx);
      }  
    };
}