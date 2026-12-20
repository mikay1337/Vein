#pragma once

// ManualMap entry (PRD FR-7, milestone M4): a thin composer over the
// per-stage modules in mm_module/*.hpp.
//
// The HOST has already done the memory-only stages before this stub runs:
// allocate SizeOfImage, copy headers+sections, apply base relocations,
// regenerate __security_cookie and normalize in-image VA fields. The in-target
// tail runs here because it resolves the TARGET's modules/exports and calls
// target code:
//
//   MmLoaderLockModule   LdrLockLoaderLock / LdrUnlockLoaderLock (gated by
//                        ManualMapOptions::RunUnderLdrLock)
//   MmImportsModule      normal then delay imports (shared walk)
//   MmExceptionModule    x64 RtlAddFunctionTable; x86 no-op
//   MmTlsModule          loader-owned LdrpHandleTlsData with manual fallback
//   MmDllMainModule      entry point with lpReserved = userdata
//   MmTlsCleanupModule   clear the injection thread's TEB slot, free the block
//
// Each stage is a standalone function with the same contract
// (x64 rcx / x86 [ebp+8] = &ManualMapRequest, returns image_base or 0), so it
// can be executed in isolation by tests. Cross-stage state (loader-lock
// cookie/held/unlock, manual TLS block/index) lives in the shared request
// block, which is also zero-initialised here as the `ManualMapRequest` data
// symbol the host locates.
//
// The loader-lock epilogue lives in every stage: a failure mid-pipeline can
// never leak the lock.

#include <array>
#include <cstdint>

#include <asmjit/core.h>
#include <asmjit/x86.h>

#include "vein/codegen/api_modules.hpp"
#include "vein/codegen/compiler.hpp"
#include "vein/codegen/manual_map_types.hpp"
#include "vein/codegen/mm_module/dllmain_module.hpp"
#include "vein/codegen/mm_module/exception_module.hpp"
#include "vein/codegen/mm_module/imports_module.hpp"
#include "vein/codegen/mm_module/loader_lock_module.hpp"
#include "vein/codegen/mm_module/tls_cleanup_module.hpp"
#include "vein/codegen/mm_module/tls_module.hpp"
#include "vein/codegen/symbol.hpp"
#include "vein/codegen/traits.hpp"

namespace vein::codegen
{

template <class Traits>
struct ManualMapModule
{
  using requirements = depends_on<MmLoaderLockModule<Traits>, MmImportsModule<Traits>,
                                  MmExceptionModule<Traits>, MmTlsModule<Traits>,
                                  MmDllMainModule<Traits>, MmTlsCleanupModule<Traits>>;
  static constexpr auto symbol = Symbol("ManualMap");

  static auto emit(Compiler<Traits>& cc) -> asmjit::Label
  {
    namespace x86 = asmjit::x86;
    auto& a = cc.assembler();

    // Shared request block (host writes it during deploy); the composer also
    // exists to publish this data symbol.
    const ManualMapRequest<Traits> zero_req{};
    (void)cc.embed_data(k_symbol_manual_map_request, &zero_req, sizeof(zero_req));

    const auto stage_labels = std::array{
        *cc.get_symbol(MmLoaderLockModule<Traits>::symbol),
        *cc.get_symbol(MmImportsModule<Traits>::symbol),
        *cc.get_symbol(MmExceptionModule<Traits>::symbol),
        *cc.get_symbol(MmTlsModule<Traits>::symbol),
        *cc.get_symbol(MmDllMainModule<Traits>::symbol),
        *cc.get_symbol(MmTlsCleanupModule<Traits>::symbol),
    };

    auto label = a.new_label();
    a.bind(label);

    if constexpr (Traits::is_x64)
    {
      // Keep rbx (callee-saved) holding the request across stage calls; the
      // stages are Win64 functions that preserve it.
      a.push(x86::rbx);
      a.sub(x86::rsp, asmjit::Imm(32));  // shadow space / alignment
      a.mov(x86::rbx, x86::rcx);
      auto done = a.new_label();
      for (const auto stage : stage_labels)
      {
        a.mov(x86::rcx, x86::rbx);
        a.call(stage);
        a.test(x86::rax, x86::rax);
        a.je(done);
      }
      a.bind(done);
      a.add(x86::rsp, asmjit::Imm(32));
      a.pop(x86::rbx);
      a.ret();
    }
    else
    {
      // stdcall: forward the argument each time; stages ret 4 (callee-clean).
      a.push(x86::ebp);
      a.mov(x86::ebp, x86::esp);
      a.push(x86::ebx);
      a.sub(x86::esp, asmjit::Imm(8));
      a.mov(x86::ebx, x86::dword_ptr(x86::ebp, 8));
      auto done = a.new_label();
      for (const auto stage : stage_labels)
      {
        a.push(x86::ebx);
        a.call(stage);
        a.test(x86::eax, x86::eax);
        a.je(done);
      }
      a.bind(done);
      a.add(x86::esp, asmjit::Imm(8));
      a.pop(x86::ebx);
      a.pop(x86::ebp);
      a.ret(asmjit::Imm(4));
    }
    return label;
  }
};

}  // namespace vein::codegen
