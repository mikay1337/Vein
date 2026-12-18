#pragma once

#include <cstddef>
#include <cstdint>

#include "vein/codegen/traits.hpp"

namespace vein::remote
{

// Execution lifecycle states stored in the remote context (byte 0).
// Host polls for ExecutionFinished; release/acquire pairing is provided by
// the shellcode writing `state` last (x64: mov with a locked prefix is NOT
// used - the field is written after all other fields, and the host reads
// with a fresh NtReadVirtualMemory each poll, which is coherent enough for
// a single-writer protocol).
enum class ExecutionState : std::uint8_t
{
  Pending = 0,
  Executing = 1,
  Finished = 2,
};

// ---------------------------------------------------------------------------
// RemoteExecutionContext<Traits>: layout of the context block that lives in
// the RW data page of every deployed stub image.
//
// Field offsets are ARCH-EXPLICIT: the same struct template yields the x86
// (Ptr = uint32_t) or x64 (Ptr = uint64_t) layout by instantiation.
// The block is written by the EXECUTED stub (BasicExecutionModule) and read
// back by the host after completion; it is never executed directly.
//
// Size budget (x64): header 0x00..0x3F, routine/arg/result 0x40..0x5F,
// fxsave area 0x60..0x1FF (512 bytes, 16-byte aligned), xsave area
// 0x200..0x21FF (8 KiB), total padded to 0x2260.
// Size budget (x86): header 0x00..0x2F, routine/arg/result 0x10..0x1F,
// fxsave area 0x30..0x22F, xsave area 0x230..0x222F, total padded to 0x2230.
// ---------------------------------------------------------------------------
template <class Traits>
struct RemoteExecutionContext
{
  using Ptr = typename Traits::Ptr;

  // The fxsave scratch is 16-byte aligned: on x64 the fxsave offset is a
  // multiple of 16 (0x60), on x86 it is 0x30. The xsave area is reserved
  // (future XCR0-aware path); the M3 hijack stub uses FXSAVE/FXRSTOR on the
  // victim stack instead, which keeps the alignment local to that thread.
  static constexpr std::uint32_t kFxsaveOffset = Traits::is_x64 ? 0x60u : 0x30u;
  static constexpr std::uint32_t kXsaveOffset = Traits::is_x64 ? 0x260u : 0x230u;
  static constexpr std::uint32_t kContextSize = Traits::is_x64 ? 0x2260u : 0x2230u;
  static constexpr std::uint32_t kHeaderSize = kFxsaveOffset;

  // Header is arranged so every field keeps the same offset on both
  // architectures except routine/argument/result (pointer-sized, after the
  // fixed 0x20-byte prologue). padding0 then bridges to the fxsave offset.
  std::uint8_t state{0};           // ExecutionState
  std::uint8_t reserved0[7]{};     //
  std::uint32_t win32_error{0};    // TEB LastErrorValue captured after routine
  std::uint32_t stage{0};          // ManualMap stage (written by injection stub)
  Ptr routine{0};                  // absolute target address of injection routine
  Ptr argument{0};                 // absolute target address of routine argument
  Ptr result{0};                   // routine return value (rax/eax)
  Ptr original_address{0};         // hijack: RIP/EIP to resume at (0 for thread-create)
  Ptr shellcode_entry{0};          // BasicExecutionModule entry (diagnostics)
  // ManualMap shellcode writes the failing NTSTATUS here (and the failing
  // MapStage into `stage`) before returning 0; host surfaces both in Error.
  std::int32_t nt_status{0};
  std::uint8_t padding0[Traits::is_x64 ? 0x24 : 8]{};  // -> fxsave offset (0x60 / 0x30)
  std::uint8_t fxsave_area[0x200]{};                 // 512-byte FXSAVE/FXRSTOR image (runtime)
  std::uint8_t xsave_area[0x2000]{};                 // 8 KiB XSAVE/XRSTOR image (runtime, optional)
};

// Layout guards: the shellcode consumes these offsets as immediates, so a
// host-side layout drift must fail compilation, not silently corrupt.
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX64>, state) == 0x00, "x64 state offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX64>, win32_error) == 0x08, "x64 win32_error offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX64>, stage) == 0x0C, "x64 stage offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX64>, routine) == 0x10, "x64 routine offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX64>, argument) == 0x18, "x64 argument offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX64>, result) == 0x20, "x64 result offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX64>, original_address) == 0x28, "x64 original offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX64>, fxsave_area) == 0x60, "x64 fxsave offset");
static_assert(sizeof(RemoteExecutionContext<codegen::TraitsX64>) == 0x2260, "x64 context size");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX86>, state) == 0x00, "x86 state offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX86>, win32_error) == 0x08, "x86 win32_error offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX86>, stage) == 0x0C, "x86 stage offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX86>, routine) == 0x10, "x86 routine offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX86>, argument) == 0x14, "x86 argument offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX86>, result) == 0x18, "x86 result offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX86>, original_address) == 0x1C, "x86 original offset");
static_assert(offsetof(RemoteExecutionContext<codegen::TraitsX86>, fxsave_area) == 0x30, "x86 fxsave offset");
static_assert(sizeof(RemoteExecutionContext<codegen::TraitsX86>) == 0x2230, "x86 context size");

}  // namespace vein::remote
