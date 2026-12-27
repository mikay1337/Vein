#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace vein::codegen
{

// Typed symbol identity (FNV-1a 64, consteval from the string literal).
// The human-readable name is kept alongside for diagnostics.
using SymbolId = std::uint64_t;

inline constexpr std::uint64_t fnv1a_basis = 0xCBF29CE484222325ull;
inline constexpr std::uint64_t fnv1a_prime = 0x100000001B3ull;

template <std::size_t N>
struct Symbol
{
  SymbolId id{};
  char name[N]{};

  consteval Symbol(const char (&text)[N]) noexcept : id(fnv1a_basis)
  {
    for (std::size_t i = 0; i < N; ++i)
    {
      name[i] = text[i];
      id ^= static_cast<std::uint8_t>(text[i]);
      id *= fnv1a_prime;
    }
  }

  [[nodiscard]] constexpr auto value() const noexcept -> SymbolId
  {
    return id;
  }
  [[nodiscard]] constexpr auto text() const noexcept -> std::string_view
  {
    // Name is NUL-terminated by the literal; strip it.
    std::size_t len = 0;
    while (len < N && name[len] != '\0')
      ++len;
    return {name, len};
  }
};

}  // namespace vein::codegen
