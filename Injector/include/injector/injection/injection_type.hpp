#pragma once
#include <span>

#include "injector/core/dll_file.hpp"
#include "injector/core/types.hpp"


namespace insomnia::injector
{
  template <InjectionType T>
  struct InjectionMethod;

  struct InjectionContext
  {
    DllFile dll_file_;
    void* user_data_;
  };
}  // namespace insomnia::injector