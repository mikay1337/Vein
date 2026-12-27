#pragma once

#include <Windows.h>

#include <memory>
#include <utility>

namespace vein
{

struct HandleDeleter
{
  void operator()(void* handle) const noexcept
  {
    if (handle != nullptr && handle != INVALID_HANDLE_VALUE)
      ::CloseHandle(handle);
  }
};

using UniqueHandle = std::unique_ptr<void, HandleDeleter>;

inline auto make_unique_handle(HANDLE handle) -> UniqueHandle
{
  return UniqueHandle{handle, HandleDeleter{}};
}

}  // namespace vein
