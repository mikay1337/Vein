#pragma once

#include <span>
#include "../shellcode/shellcode_builder.hpp"
#include "../core/context.hpp"

namespace insomnia::injector
{
  class ManualMapContext
  {
   public:
        InjectorContext* injector_ctx;
        ShellCodeBuilder* builder_;
  };
}  // namespace insomnia::injector