#pragma once

#include "processes_snapshot.hpp"

#include <memory>

namespace insomnia::injector
{
  struct HandleDeleter
  {
    void operator()(HANDLE h) const
    {
      if (h != nullptr && h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    }
  };
  using UniqueHandle = std::unique_ptr<void, HandleDeleter>;
}  // namespace insomnia::injector