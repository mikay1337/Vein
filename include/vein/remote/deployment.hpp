#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "vein/core/arch.hpp"
#include "vein/core/result.hpp"
#include "vein/process/memory.hpp"
#include "vein/process/process.hpp"
#include "vein/remote/context.hpp"

namespace vein::remote
{

inline constexpr std::size_t kPageSize = 0x1000;

// ---------------------------------------------------------------------------
// StubRegion: one remote virtual region holding the deployed stub image.
//
// Layout (one contiguous allocation):
//   [0, code_bytes)            .text   -> PAGE_EXECUTE_READ
//   align_up(code_bytes,page)  .data   -> PAGE_READWRITE
//
// Label offsets produced by Compiler are relative to the flattened image
// base (section 0 at offset 0). Because code and data are page separated
// remotely, build_at_base() is given the remote base and the split copies
// preserve per-section bytes; the offsets reported by BuiltShellcode are
// then translated by the host:
//     remote_offset = (symbol < code_bytes) ? symbol
//                     : symbol - code_bytes + data_page_offset
// where code_bytes is the real .text size before page padding. Callers who
// only need ENTRY offsets (into .text) never observe the translation.
// ---------------------------------------------------------------------------
struct StubRegion
{
  std::uintptr_t base{0};
  std::size_t size{0};
  std::size_t code_bytes{0};  // real .text size (pre padding)
  std::size_t data_bytes{0};  // real .data size (pre padding)
  // Offset of the .data section inside the region (page aligned).
  std::size_t data_offset(const StubRegion& self) const noexcept
  {
    return (self.code_bytes + kPageSize - 1) & ~(kPageSize - 1);
  }

  [[nodiscard]] auto free(const RemoteMemory& mem) const -> Result<void>
  {
    if (base == 0)
      return Result<void>::ok();
    return mem.free(base);
  }
};

// Translates a flattened-image label offset into a region offset.
inline auto region_offset(std::uint32_t flat_offset, std::size_t code_bytes, std::size_t data_page_offset) noexcept
    -> std::uint32_t
{
  if (static_cast<std::size_t>(flat_offset) < code_bytes)
    return flat_offset;
  return static_cast<std::uint32_t>(static_cast<std::size_t>(flat_offset) - code_bytes + data_page_offset);
}

// ---------------------------------------------------------------------------
// Deployment: RAII owner of one StubRegion. Guarantees the remote pages are
// freed exactly once - on success the caller explicitly commits the region
// ownership to the execution result pipeline (M5) or frees via release().
// ---------------------------------------------------------------------------
class Deployment
{
 public:
  Deployment() = default;
  Deployment(const Process& process, StubRegion region) noexcept : process_(process.handle()), region_(region)
  {
  }

  Deployment(const Deployment&) = delete;
  auto operator=(const Deployment&) -> Deployment& = delete;

  Deployment(Deployment&& other) noexcept : process_(other.process_), region_(other.region_)
  {
    other.process_ = nullptr;
    other.region_ = {};
  }

  auto operator=(Deployment&& other) noexcept -> Deployment&
  {
    if (this != &other)
    {
      reset();
      process_ = other.process_;
      region_ = other.region_;
      other.process_ = nullptr;
      other.region_ = {};
    }
    return *this;
  }

  ~Deployment()
  {
    reset();
  }

  // Releases the remote region (best effort) and clears ownership.
  auto reset() noexcept -> void
  {
    if (region_.base != 0 && process_ != nullptr)
      free_region(process_, region_);
    process_ = nullptr;
    region_ = {};
  }

  [[nodiscard]] auto region() const noexcept -> const StubRegion&
  {
    return region_;
  }
  [[nodiscard]] auto valid() const noexcept -> bool
  {
    return region_.base != 0;
  }

  // Transfers ownership to the caller without freeing.
  auto release() noexcept -> StubRegion
  {
    auto copy = region_;
    process_ = nullptr;
    region_ = {};
    return copy;
  }

 private:
  static auto free_region(HANDLE process_handle, const StubRegion& region) -> void;

  HANDLE process_{nullptr};
  StubRegion region_{};
};

inline auto align_up(std::size_t value, std::size_t alignment) noexcept -> std::size_t
{
  return (value + alignment - 1) & ~(alignment - 1);
}

// Allocates the region, writes code/data, and flips code to RX. On ANY
// failure the region is freed before returning (no leak window).
// `low` requests the below-4GiB allocation policy (cross-bitness matrix).
auto deploy_stub(const RemoteMemory& mem, const std::vector<std::uint8_t>& code, const std::vector<std::uint8_t>& data,
                 bool low) -> Result<StubRegion>;

// Writes the remote context header fields (routine/argument/original_address/
// shellcode_entry). `context_offset` is a REGION-relative offset of the
// context block (already includes the data page offset) - see engine.cpp
// where region_offset() translates flattened label offsets.
template <class Traits>
auto patch_remote_context(const RemoteMemory& mem, const StubRegion& region, std::uint32_t context_offset,
                          typename Traits::Ptr routine, typename Traits::Ptr argument,
                          typename Traits::Ptr original_address, typename Traits::Ptr shellcode_entry) -> Result<void>
{
  struct Header
  {
    typename Traits::Ptr routine;
    typename Traits::Ptr argument;
    typename Traits::Ptr result;
    typename Traits::Ptr original_address;
    typename Traits::Ptr shellcode_entry;
  };
  // routine offset is 0x10 on both archs (see context.hpp asserts).
  constexpr std::uint32_t kOffRoutine = 0x10;
  Header header{routine, argument, 0, original_address, shellcode_entry};
  return mem.write(region.base + context_offset + kOffRoutine, &header, sizeof(header));
}

// Reads back the full remote context (used by the poll loop).
// `context_offset` is a REGION-relative offset (see patch_remote_context).
template <class Traits>
auto read_remote_context(const RemoteMemory& mem, const StubRegion& region, std::uint32_t context_offset)
    -> Result<RemoteExecutionContext<Traits>>
{
  RemoteExecutionContext<Traits> ctx{};
  auto result = mem.read(region.base + context_offset, &ctx, sizeof(ctx));
  if (!result)
    return Result<RemoteExecutionContext<Traits>>::err(result.error());
  return Result<RemoteExecutionContext<Traits>>::ok(ctx);
}

}  // namespace vein::remote
