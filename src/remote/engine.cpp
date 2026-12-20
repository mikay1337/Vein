#include "vein/remote/engine.hpp"

#include <Windows.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

#include "vein/codegen/compiler.hpp"
#include "vein/codegen/execution_modules.hpp"
#include "vein/remote/engine_impl.hpp"
#include "vein/codegen/traits.hpp"
#include "vein/core/result.hpp"
#include "vein/nt/ntdll.hpp"
#include "vein/process/memory.hpp"
#include "vein/process/process.hpp"
#include "vein/process/snapshot.hpp"
#include "vein/remote/context.hpp"
#include "vein/remote/deployment.hpp"
#include "vein/remote/thread_select.hpp"

namespace vein::remote
{

namespace
{

using TraitsX86 = codegen::TraitsX86;
using TraitsX64 = codegen::TraitsX64;

// ---------------------------------------------------------------------------
// Per-arch engine implementation. Everything target-width-dependent lives
// in this struct; RemoteExecutor::execute dispatches here by process Arch.
// ---------------------------------------------------------------------------
template <class Traits>
struct Impl
{
  using Ctx = RemoteExecutionContext<Traits>;
  using Cc = codegen::Compiler<Traits>;

  // What one build pass learns (sizes + flattened symbol offsets).
  struct Layout
  {
    std::size_t code_bytes{0};
    std::size_t data_bytes{0};
    std::uint32_t nt_entry_flat{0};
    std::uint32_t hijack_entry_flat{0};
    std::uint32_t context_flat{0};
    std::uint32_t basic_flat{0};
  };

  static auto emit_all(Cc& cc) -> void
  {
    (void)cc.template emit_module<codegen::BasicExecutionModule<Traits>>();
    (void)cc.template emit_module<codegen::NtCreateThreadEntryModule<Traits>>();
    (void)cc.template emit_module<codegen::ThreadHijackEntryModule<Traits>>();
  }

  // Injection deploy emits the same M3 stack plus caller modules (lazily,
  // through the type-erased EmitFn).
  static auto emit_all_injection(Cc& cc, detail::EmitFn& emit) -> void
  {
    emit_all(cc);
    emit(static_cast<void*>(&cc), Traits::arch);
  }

  static auto measure() -> Result<Layout>
  {
    return measure_with(nullptr);
  }

  static auto measure_with(detail::EmitFn* emit) -> Result<Layout>
  {
    Cc cc;
    if (emit != nullptr)
      emit_all_injection(cc, *emit);
    else
      emit_all(cc);
    auto image = cc.build_at_base(0x10000);
    if (!image)
      return Result<Layout>::err(image.error());
    Layout layout{};
    layout.code_bytes = image.value().code.size();
    layout.data_bytes = image.value().data.size();
    auto find = [&](std::string_view name) -> std::uint32_t {
      auto it = image.value().named_symbols.find(std::string(name));
      return it == image.value().named_symbols.end() ? 0xFFFFFFFFu : it->second;
    };
    layout.nt_entry_flat = find(codegen::k_symbol_nt_create_thread_entry.text());
    layout.hijack_entry_flat = find(codegen::k_symbol_thread_hijack_entry.text());
    layout.context_flat = find(codegen::k_symbol_execution_context.text());
    layout.basic_flat = find(codegen::k_symbol_basic_execution.text());
    if (layout.nt_entry_flat == 0xFFFFFFFFu || layout.hijack_entry_flat == 0xFFFFFFFFu ||
        layout.context_flat == 0xFFFFFFFFu || layout.basic_flat == 0xFFFFFFFFu)
      return Result<Layout>::err(ErrorCode::InternalError, "execution symbol missing in measure pass");
    return Result<Layout>::ok(layout);
  }

  // Full deploy: allocate -> rebuild at base -> write -> protect RX ->
  // patch context. On any failure the region is freed here (single owner).
  struct Deployed
  {
    StubRegion region{};
    std::uint32_t entry_offset{0};     // region offset of chosen entry
    std::uint32_t context_offset{0};   // region offset of context block
  };

  static auto deploy(Process& process, const RemoteMemory& mem, ExecutionMethod method, std::uint64_t routine,
                     std::uint64_t argument, std::uint64_t original_address, std::uint32_t custom_entry_offset)
      -> Result<Deployed>
  {
    return deploy_impl(process, mem, method, routine, argument, original_address, custom_entry_offset, nullptr,
                       nullptr, std::string_view{});
  }

  // Injection deploy: same pipeline, but the routine/argument pair is
  // produced by `hook` after the region is allocated (hook may write its own
  // remote parameter block) and the entry is chosen by symbol name.
  static auto deploy_impl(Process& process, const RemoteMemory& mem, ExecutionMethod method, std::uint64_t routine,
                          std::uint64_t argument, std::uint64_t original_address,
                          std::uint32_t custom_entry_offset, detail::EmitFn* emit,
                          RemoteExecutor::DeployHook* hook, std::string_view entry_symbol) -> Result<Deployed>
  {
    (void)process;
    auto layout_result = measure_with(emit);
    if (!layout_result)
      return Result<Deployed>::err(layout_result.error());
    const Layout& layout = layout_result.value();

    const std::size_t data_page = align_up(layout.code_bytes == 0 ? kPageSize : layout.code_bytes, kPageSize);
    const std::size_t data_pages = align_up(layout.data_bytes == 0 ? kPageSize : layout.data_bytes, kPageSize);
    const std::size_t total = data_page + data_pages;

    auto base_result = mem.requires_low_addresses()
                           ? mem.allocate_low(total, PAGE_READWRITE)
                           : mem.allocate(0, total, PAGE_READWRITE);
    if (!base_result)
      return Result<Deployed>::err(base_result.error());
    const std::uintptr_t base = base_result.value();

    auto fail = [&](Error error) -> Result<Deployed> {
      (void)mem.free(base);
      return Result<Deployed>::err(error);
    };

    Cc cc;
    if (emit != nullptr)
      emit_all_injection(cc, *emit);
    else
      emit_all(cc);
    auto image = cc.build_at_base(static_cast<std::uint64_t>(base));
    if (!image)
      return fail(image.error());
    // Codegen is deterministic: sizes must match the measure pass.
    if (image.value().code.size() != layout.code_bytes || image.value().data.size() != layout.data_bytes)
      return fail(Error{ErrorCode::InternalError, "codegen layout changed between passes"});

    StubRegion region{};
    region.base = base;
    region.code_bytes = layout.code_bytes;
    region.data_bytes = layout.data_bytes;
    region.size = total;

    if (!image.value().code.empty())
    {
      if (auto w = mem.write(base, image.value().code.data(), image.value().code.size()); !w)
        return fail(w.error());
    }
    const std::uintptr_t data_base = base + data_page;
    if (!image.value().data.empty())
    {
      if (auto w = mem.write(data_base, image.value().data.data(), image.value().data.size()); !w)
        return fail(w.error());
    }

    const std::uint32_t ctx_region_offset =
        region_offset(layout.context_flat, layout.code_bytes, data_page);
    std::uint32_t entry_flat = 0;
    if (hook != nullptr)
    {
      const auto it = image.value().named_symbols.find(std::string(entry_symbol));
      if (it == image.value().named_symbols.end())
        return fail(Error{ErrorCode::InternalError, "injection entry symbol not emitted: " + std::string(entry_symbol)});
      // Injection path: thread still enters via the execution thunk so
      // BasicExecution runs and the poll/free discipline holds. Entering
      // `entry_symbol` directly skips BasicExecution (state never flips,
      // argument register wrong) -- it names the routine the hook patches
      // into the context, validated above, not the thread entry.
      entry_flat = method == ExecutionMethod::NtCreateThreadEx ? layout.nt_entry_flat : layout.hijack_entry_flat;
    }
    else
    {
      entry_flat = custom_entry_offset != 0
                       ? custom_entry_offset
                       : (method == ExecutionMethod::NtCreateThreadEx ? layout.nt_entry_flat
                                                                       : layout.hijack_entry_flat);
    }
    const std::uint32_t entry_region_offset = region_offset(entry_flat, layout.code_bytes, data_page);

    // Injection hooks learn the routine/argument only now that the region
    // exists (their parameter blocks live inside it).
    std::uint64_t final_routine = routine;
    std::uint64_t final_argument = argument;
    if (hook != nullptr)
    {
      RemoteExecutor::DeployInfo info{};
      info.stub_base = base;
      info.context_address = base + ctx_region_offset;
      info.symbol_address = [&base, &image, &layout, &data_page](std::string_view name) -> std::uint64_t {
        const auto it = image.value().named_symbols.find(std::string(name));
        if (it == image.value().named_symbols.end())
          return 0;
        return static_cast<std::uint64_t>(base + region_offset(it->second, layout.code_bytes, data_page));
      };
      auto hooked = (*hook)(info);
      if (!hooked)
        return fail(hooked.error());
      final_routine = hooked.value().first;
      final_argument = hooked.value().second;
    }

    const auto entry_remote = static_cast<typename Traits::Ptr>(base + entry_region_offset);
    if (auto p = patch_remote_context<Traits>(mem, region, ctx_region_offset,
                                              static_cast<typename Traits::Ptr>(final_routine),
                                              static_cast<typename Traits::Ptr>(final_argument),
                                              static_cast<typename Traits::Ptr>(original_address),
                                              entry_remote);
        !p)
      return fail(p.error());

    if (layout.code_bytes != 0)
    {
      if (auto pr = mem.protect(base, layout.code_bytes, PAGE_EXECUTE_READ); !pr)
        return fail(pr.error());
    }

    Deployed deployed{};
    deployed.region = region;
    deployed.entry_offset = entry_region_offset;
    deployed.context_offset = ctx_region_offset;
    return Result<Deployed>::ok(deployed);
  }

  static auto poll_finished(const RemoteMemory& mem, const Deployed& deployed, std::uint32_t tid,
                            std::chrono::milliseconds timeout) -> Result<ExecutionOutcome>
  {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline)
    {
      auto ctx = read_remote_context<Traits>(mem, deployed.region, deployed.context_offset);
      if (!ctx)
        return Result<ExecutionOutcome>::err(ctx.error());
      if (ctx.value().state == static_cast<std::uint8_t>(ExecutionState::Finished))
      {
        ExecutionOutcome out{};
        out.result = ctx.value().result;
        out.win32_error = ctx.value().win32_error;
        out.stage = ctx.value().stage;
        out.nt_status = ctx.value().nt_status;
        out.stub_base = deployed.region.base;
        out.stub_size = deployed.region.size;
        out.thread_id = tid;
        out.timed_out = false;
        return Result<ExecutionOutcome>::ok(out);
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return Result<ExecutionOutcome>::err(ErrorCode::Timeout, "remote execution timed out");
  }

  // --- thread context helpers ---------------------------------------------
  static auto get_instruction_pointer(HANDLE thread) -> std::optional<std::uint64_t>
  {
    // Runtime arch dispatch (NOT if constexpr): an x86 host still needs the
    // 64-bit CONTEXT struct for x64 targets (NtCreateThreadEx path does not
    // use these helpers, but ThreadHijack on x64 hosts needs CONTEXT, and
    // an x86 host compiling Impl<TraitsX64> must still compile).
    if (Traits::arch == Arch::X64)
    {
#if defined(_M_X64)
      CONTEXT ctx{};
      ctx.ContextFlags = CONTEXT_CONTROL;
      if (!::GetThreadContext(thread, &ctx))
        return std::nullopt;
      return ctx.Rip;
#else
      // 32-bit host: hijack of x64 targets is rejected before reaching
      // here (UnsupportedCrossBitness); a CompileOnly 64-bit CONTEXT is
      // declared via the WOW64 layout below, never executed.
      return std::nullopt;
#endif
    }
    WOW64_CONTEXT ctx{};
    ctx.ContextFlags = WOW64_CONTEXT_CONTROL;
    if (!::Wow64GetThreadContext(thread, &ctx))
      return std::nullopt;
    return ctx.Eip;
  }

  static auto set_instruction_pointer(HANDLE thread, std::uint64_t ip) -> bool
  {
    if (Traits::arch == Arch::X64)
    {
#if defined(_M_X64)
      CONTEXT ctx{};
      ctx.ContextFlags = CONTEXT_CONTROL;
      if (!::GetThreadContext(thread, &ctx))
        return false;
      ctx.ContextFlags = CONTEXT_CONTROL;
      ctx.Rip = ip;
      return ::SetThreadContext(thread, &ctx) != FALSE;
#else
      (void)thread;
      (void)ip;
      return false;  // unreachable: rejected by hijack_supported_on_this_host
#endif
    }
    WOW64_CONTEXT ctx{};
    ctx.ContextFlags = WOW64_CONTEXT_CONTROL;
    if (!::Wow64GetThreadContext(thread, &ctx))
      return false;
    ctx.ContextFlags = WOW64_CONTEXT_CONTROL;
    ctx.Eip = static_cast<DWORD>(ip);
    return ::Wow64SetThreadContext(thread, &ctx) != FALSE;
  }

  static auto in_region(const StubRegion& region, std::uint64_t address) -> bool
  {
    const std::uint64_t begin = region.base;
    return address >= begin && address < begin + region.size;
  }

  // The hijacked RIP must be committed executable memory in the target: a
  // value sampled mid-transition may point at kernel space or an unbacked
  // address, and redirecting it would corrupt the thread's return path.
  static auto executable_in_target(Process& process, std::uint64_t ip) -> bool
  {
    if (ip > std::numeric_limits<std::uintptr_t>::max())
      return false;
    MEMORY_BASIC_INFORMATION mbi{};
    const auto address = static_cast<std::uintptr_t>(ip);
    if (::VirtualQueryEx(process.handle(), reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == 0)
      return false;
    return mbi.State == MEM_COMMIT && detail::is_executable_protect(mbi.Protect);
  }

  static auto run_thread_create(Process& process, const RemoteMemory& mem, const Deployed& deployed,
                                const Options& options) -> Result<ExecutionOutcome>
  {
    const auto& ntdll = nt::get_ntdll();
    if (!ntdll.valid() || ntdll.create_thread_ex == nullptr)
      return Result<ExecutionOutcome>::err(ErrorCode::InternalError, "NtCreateThreadEx unavailable");

    const std::uintptr_t entry = deployed.region.base + deployed.entry_offset;
    HANDLE thread = nullptr;
    const nt::NtStatus status =
        ntdll.create_thread_ex(&thread, THREAD_ALL_ACCESS, nullptr, process.handle(),
                               reinterpret_cast<void*>(entry), nullptr, 0, 0, 0, 0, nullptr);
    if (!nt::nt_success(status) || thread == nullptr)
      return Result<ExecutionOutcome>::err(nt::make_nt_error("NtCreateThreadEx failed", status));

    const std::uint32_t tid = ::GetThreadId(thread);
    auto outcome = poll_finished(mem, deployed, tid, options.timeout);
    if (!outcome)
    {
      // Timeout: region intentionally leaked (thread may still reference it).
      ::CloseHandle(thread);
      return outcome;
    }
    ::WaitForSingleObject(thread, INFINITE);
    ::CloseHandle(thread);
    return outcome;
  }

  static auto run_hijack(Process& process, const RemoteMemory& mem, const Deployed& deployed,
                         std::uint64_t routine, std::uint64_t argument, const Options& options)
      -> Result<ExecutionOutcome>
  {
    const std::uint32_t self_tid = ::GetCurrentThreadId();
    HANDLE thread = nullptr;
    std::uint32_t chosen_tid = 0;
    std::uint64_t original_ip = 0;

    // Snapshot sampling can miss every usable candidate (thread states churn
    // between the query and the suspend), so retry a few times before giving
    // up. Candidates are ranked (thread_select.hpp): running user code first,
    // then user-mode waits, then kernel waits; suspended threads never qualify
    // because one ResumeThread could not wake them.
    constexpr int kSnapshotAttempts = 3;
    for (int attempt = 0; attempt < kSnapshotAttempts && thread == nullptr; ++attempt)
    {
      auto snapshot = ProcessesSnapshot::capture();
      if (!snapshot)
        return Result<ExecutionOutcome>::err(snapshot.error());
      const ProcessSnapshotInfo* info = snapshot.value().find_process(process.pid());
      if (info == nullptr)
        return Result<ExecutionOutcome>::err(ErrorCode::ProcessNotFound, "target pid not in snapshot");

      std::vector<const ThreadSnapshotInfo*> ranked;
      ranked.reserve(info->threads.size());
      for (const auto& t : info->threads)
      {
        if (t.tid == self_tid || t.tid == 0)
          continue;
        if (detail::hijack_candidate_score(t.thread_state, t.wait_reason, t.start_address) == 0)
          continue;
        ranked.push_back(&t);
      }
      std::stable_sort(ranked.begin(), ranked.end(), [](const ThreadSnapshotInfo* a, const ThreadSnapshotInfo* b) {
        return detail::hijack_candidate_score(a->thread_state, a->wait_reason, a->start_address) >
               detail::hijack_candidate_score(b->thread_state, b->wait_reason, b->start_address);
      });

      for (const ThreadSnapshotInfo* candidate_info : ranked)
      {
        HANDLE candidate = ::OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                                            THREAD_QUERY_INFORMATION,
                                        FALSE, candidate_info->tid);
        if (candidate == nullptr)
          continue;
        const DWORD previous = ::SuspendThread(candidate);
        if (previous == static_cast<DWORD>(-1) ||
            !detail::accept_hijack_candidate(static_cast<std::uint32_t>(previous)))
        {
          // Already suspended (or unreadable): restore its count and skip.
          if (previous != static_cast<DWORD>(-1))
            ::ResumeThread(candidate);
          ::CloseHandle(candidate);
          continue;
        }
        auto ip = get_instruction_pointer(candidate);
        if (!ip || in_region(deployed.region, *ip) || !executable_in_target(process, *ip))
        {
          ::ResumeThread(candidate);
          ::CloseHandle(candidate);
          continue;
        }
        thread = candidate;
        chosen_tid = candidate_info->tid;
        original_ip = *ip;
        break;
      }
      if (thread == nullptr && attempt + 1 < kSnapshotAttempts)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    if (thread == nullptr)
      return Result<ExecutionOutcome>::err(ErrorCode::RemoteError, "no hijackable thread found");

    // Injection deploys resolved routine/argument into the context at deploy
    // time; re-read them so the hijack re-patch below preserves them.
    std::uint64_t effective_routine = routine;
    std::uint64_t effective_argument = argument;
    if (auto ctx = read_remote_context<Traits>(mem, deployed.region, deployed.context_offset))
    {
      effective_routine = ctx.value().routine;
      effective_argument = ctx.value().argument;
    }

    const auto entry_remote = static_cast<typename Traits::Ptr>(deployed.region.base + deployed.entry_offset);
    if (auto p = patch_remote_context<Traits>(mem, deployed.region, deployed.context_offset,
                                              static_cast<typename Traits::Ptr>(effective_routine),
                                              static_cast<typename Traits::Ptr>(effective_argument),
                                              static_cast<typename Traits::Ptr>(original_ip),
                                              entry_remote);
        !p)
    {
      ::ResumeThread(thread);
      ::CloseHandle(thread);
      return Result<ExecutionOutcome>::err(p.error());
    }

    if (!set_instruction_pointer(thread, deployed.region.base + deployed.entry_offset))
    {
      ::ResumeThread(thread);
      ::CloseHandle(thread);
      return Result<ExecutionOutcome>::err(ErrorCode::RemoteError, "SetThreadContext failed");
    }
    // Exactly one resume: the stub restores state and jumps back itself.
    ::ResumeThread(thread);

    auto outcome = poll_finished(mem, deployed, chosen_tid, options.timeout);
    if (!outcome)
    {
      // Timeout: region intentionally leaked; thread may still be in stub.
      ::CloseHandle(thread);
      return outcome;
    }

    // Verify the thread left the stub region before the caller frees it.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
    bool left = false;
    while (std::chrono::steady_clock::now() < deadline)
    {
      if (::SuspendThread(thread) == static_cast<DWORD>(-1))
        break;
      auto ip = get_instruction_pointer(thread);
      const bool inside = ip && in_region(deployed.region, *ip);
      ::ResumeThread(thread);
      if (!inside)
      {
        left = true;
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    ::CloseHandle(thread);
    if (!left)
      return Result<ExecutionOutcome>::err(
          ErrorCode::Timeout, "hijacked thread did not leave stub region (region intentionally leaked)");
    return outcome;
  }

  static auto execute(Process& process, const RemoteMemory& mem, ExecutionMethod method, std::uint64_t routine,
                      std::uint64_t argument, const Options& options, std::uint32_t custom_entry_offset)
      -> Result<ExecutionOutcome>
  {
    return execute_impl(process, mem, method, routine, argument, options, custom_entry_offset, nullptr, nullptr,
                        std::string_view{});
  }

  static auto execute_injection(Process& process, const RemoteMemory& mem, ExecutionMethod method,
                                const Options& options, detail::EmitFn& emit, RemoteExecutor::DeployHook& hook,
                                std::string_view entry_symbol) -> Result<ExecutionOutcome>
  {
    return execute_impl(process, mem, method, 0, 0, options, 0, &emit, &hook, entry_symbol);
  }

  static auto execute_impl(Process& process, const RemoteMemory& mem, ExecutionMethod method, std::uint64_t routine,
                           std::uint64_t argument, const Options& options, std::uint32_t custom_entry_offset,
                           detail::EmitFn* emit, RemoteExecutor::DeployHook* hook,
                           std::string_view entry_symbol) -> Result<ExecutionOutcome>
  {
    // Hijack deploys with original_address=0 and patches it after picking
    // the victim (the poll loop reads the final value); thread-create has
    // no original address. Injection hooks resolve the real routine/argument
    // during deploy; hijack re-patches them when it picks the victim.
    auto deployed_result = deploy_impl(process, mem, method, routine, argument, 0, custom_entry_offset, emit, hook,
                                       entry_symbol);
    if (!deployed_result)
      return Result<ExecutionOutcome>::err(deployed_result.error());
    const Deployed& deployed = deployed_result.value();
    const StubRegion& region = deployed.region;

    auto outcome = method == ExecutionMethod::NtCreateThreadEx
                       ? run_thread_create(process, mem, deployed, options)
                       : run_hijack(process, mem, deployed, routine, argument, options);

    if (!outcome)
    {
      // Host-side failures (bad thread, context patch) are safe to clean
      // up. Timeout errors deliberately leak the region: the executing
      // thread may still reference it.
      if (outcome.error().code != ErrorCode::Timeout)
        (void)mem.free(region.base);
      return outcome;
    }
    (void)mem.free(region.base);
    return outcome;
  }
};

}  // namespace

auto hijack_supported_on_this_host() noexcept -> bool
{
#if defined(_M_X64)
  return true;
#else
  // A 32-bit host cannot Get/Set a 64-bit thread context through the APIs
  // it can call; only same-arch hijack is supported there.
  return false;
#endif
}

auto RemoteExecutor::execute(ExecutionMethod method, Arch target_arch, std::uint64_t routine, std::uint64_t argument,
                             const Options& options) -> Result<ExecutionOutcome>
{
  return execute(method, target_arch, routine, argument, options, 0);
}

static auto dump_hook(RemoteExecutor& exec) -> void
{
  (void)exec;
}

auto RemoteExecutor::execute(ExecutionMethod method, Arch target_arch, std::uint64_t routine, std::uint64_t argument,
                             const Options& options, std::uint32_t entry_offset) -> Result<ExecutionOutcome>
{
  if (method == ExecutionMethod::ThreadHijack && target_arch == Arch::X64 && !hijack_supported_on_this_host())
    return Result<ExecutionOutcome>::err(ErrorCode::UnsupportedCrossBitness,
                                         "ThreadHijack x86 host -> x64 target is unsupported");

  switch (target_arch)
  {
    case Arch::X86:
      return Impl<TraitsX86>::execute(process_, memory_, method, routine, argument, options, entry_offset);
    case Arch::X64:
      return Impl<TraitsX64>::execute(process_, memory_, method, routine, argument, options, entry_offset);
    default:
      return Result<ExecutionOutcome>::err(ErrorCode::ArchMismatch, "unknown target architecture");
  }
}

namespace detail
{

auto execute_injection_impl(RemoteExecutor& executor, ExecutionMethod method, Arch target_arch,
                            const Options& options, EmitFn&& emit, RemoteExecutor::DeployHook&& hook,
                            std::string_view entry_symbol) -> Result<ExecutionOutcome>
{
  if (method == ExecutionMethod::ThreadHijack && target_arch == Arch::X64 && !hijack_supported_on_this_host())
    return Result<ExecutionOutcome>::err(ErrorCode::UnsupportedCrossBitness,
                                         "ThreadHijack x86 host -> x64 target is unsupported");
  switch (target_arch)
  {
    case Arch::X86:
      return Impl<TraitsX86>::execute_injection(executor.process_handle_for_impl(), executor.memory_for_impl(),
                                                method, options, emit, hook, entry_symbol);
    case Arch::X64:
      return Impl<TraitsX64>::execute_injection(executor.process_handle_for_impl(), executor.memory_for_impl(),
                                                method, options, emit, hook, entry_symbol);
    default:
      return Result<ExecutionOutcome>::err(ErrorCode::ArchMismatch, "unknown target architecture");
  }
}

}  // namespace detail

}  // namespace vein::remote
