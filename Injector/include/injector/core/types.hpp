#pragma once

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <variant>
#include <vector>

namespace insomnia::injector
{
  enum class InjectionType : unsigned char
  {
    LoadLibraryX,  // use X because conflict with LoadLibraryEx macro
    ManualMap
  };

  enum class ExecutionType : unsigned char
  {
    NtCreateThreadEx,
    ThreadHijack,
  };

  template <class... Ts>
  struct overloaded : Ts...
  {
    using Ts::operator()...;
  };
  template <class... Ts>
  overloaded(Ts...) -> overloaded<Ts...>;

}  // namespace insomnia::injector