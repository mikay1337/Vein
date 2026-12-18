#pragma once

#include <memory>
#include <vector>

#include "InsomniaCore/external/phnt/phnt.h"

namespace insomnia::injector
{
  class ProcessesSnapshot
  {
   public:
    auto get_current_process_id()
    {
      return reinterpret_cast<std::int64_t>(current_process_->UniqueProcessId);
    }
    auto get_current_thread_id()
    {
      return reinterpret_cast<std::int64_t>(current_thread_->ClientId.UniqueThread);
    }

    auto get_current_process() -> PSYSTEM_PROCESS_INFORMATION
    {
      return current_process_;
    }

    auto get_current_thread() -> PSYSTEM_THREAD_INFORMATION
    {
      return current_thread_;
    }

    auto set_process(std::int64_t pid) -> bool
    {
      for (auto* p = process_first(); p != nullptr; p = process_next())
        if (get_current_process_id() == pid)
          return true;
      return false;
    }

    auto set_thread(int tid) -> bool
    {
      for (auto* p = thread_first(); p != nullptr; p = thread_next())
        if (get_current_thread_id() == tid)
          return true;
      return false;
    }

    template <std::predicate<bool, PSYSTEM_PROCESS_INFORMATION> Pred>
    auto set_process(Pred pred)
    {
      for (auto* p = process_first(); p != nullptr; p = process_next())
        if (pred(p))
          return true;
      return false;
    }
    template <std::predicate<bool, PSYSTEM_THREAD_INFORMATION> Pred>
    auto set_thread(Pred pred)
    {
      for (auto* t = thread_first(); t != nullptr; t = thread_next())
        if (pred(t))
          return true;
      return false;
    }

    auto thread_first() -> PSYSTEM_THREAD_INFORMATION
    {
      thread_index_ = 0;
      current_thread_ = &current_process_->Threads[thread_index_];
      return current_thread_;
    }

    auto thread_next() -> PSYSTEM_THREAD_INFORMATION
    {
      ++thread_index_;
      if (thread_index_ >= current_process_->NumberOfThreads)
      {
        return nullptr;
      }
      current_thread_ = &current_process_->Threads[thread_index_];
      return current_thread_;
    }

    auto process_first() -> PSYSTEM_PROCESS_INFORMATION
    {
      current_process_ = reinterpret_cast<PSYSTEM_PROCESS_INFORMATION>(context_buffer_.data());
      current_thread_ = &current_process_->Threads[0];
      return current_process_;
    }

    auto process_next() -> PSYSTEM_PROCESS_INFORMATION
    {
      if (current_process_->NextEntryOffset == 0)
        return nullptr;

      current_process_ = reinterpret_cast<PSYSTEM_PROCESS_INFORMATION>(
          reinterpret_cast<std::uint8_t*>(current_process_) + current_process_->NextEntryOffset);

      current_thread_ = &current_process_->Threads[0];
      return current_process_;
    }

   private:
    auto refresh()
    {
      if (context_buffer_.size() < 0x10000)
        context_buffer_.resize(0x10000);
      ULONG ret = 0;
      while (true)
      {
        auto status = NtQuerySystemInformation(SystemProcessInformation, context_buffer_.data(),
                                               (ULONG)context_buffer_.size(), &ret);

        if (status == STATUS_INFO_LENGTH_MISMATCH)
        {
          context_buffer_.resize(ret + 0x1000);
          continue;
        }

        if (!NT_SUCCESS(status))
          return false;

        break;
      }
      process_first();
      thread_first();
      return true;
    }
    ProcessesSnapshot() = default;

   public:
    static auto create() -> std::unique_ptr<ProcessesSnapshot>
    {
      ProcessesSnapshot ctx{};
      if (!ctx.refresh())
        return nullptr;
      return std::make_unique<ProcessesSnapshot>(std::move(ctx));
    }

   private:
    std::vector<std::uint8_t> context_buffer_;
    PSYSTEM_PROCESS_INFORMATION current_process_ = nullptr;
    std::size_t thread_index_ = 0;
    PSYSTEM_THREAD_INFORMATION current_thread_ = nullptr;
  };

}  // namespace insomnia::injector