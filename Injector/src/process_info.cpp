
#include "injector/core/process_info.hpp"


#define NEXT_SYSTEM_PROCESS_ENTRY(process) \
    reinterpret_cast<PSYSTEM_PROCESS_INFORMATION>(reinterpret_cast<char*>(process) + process->NextEntryOffset)
#define DEFINE_NT_API(NAME) \
    auto My##NAME = reinterpret_cast<decltype(&NAME)>(GetProcAddress(GetModuleHandleA("ntdll.dll"), #NAME))

namespace Insomnia::injector
{
    static DEFINE_NT_API(NtQueryInformationProcess);
    static DEFINE_NT_API(NtQuerySystemInformation);
    static DEFINE_NT_API(NtQueryInformationThread);
    static DEFINE_NT_API(NtDelayExecution);
    static DEFINE_NT_API(NtWaitForSingleObject);
    static DEFINE_NT_API(NtWaitForMultipleObjects);
    static DEFINE_NT_API(NtSignalAndWaitForSingleObject);
    static std::uintptr_t MyNtUserMsgWaitForMultipleObjectsEx = reinterpret_cast<std::uintptr_t>(
        GetProcAddress(GetModuleHandleA("win32u.dll"), "NtUserMsgWaitForMultipleObjectsEx"));
    //static DEFINE_NT_API(NtUserMsgWaitForMultipleObjectsEx);

    process_info::process_info() {}

    bool process_info::refesh_Information() noexcept
    {
        
        process_info_buffer_.resize(0x10000);
        ULONG returnLength = 0;
        NTSTATUS status;

        while (true)
        {
            status = MyNtQuerySystemInformation(SystemProcessInformation, process_info_buffer_.data(),
                                                static_cast<ULONG>(process_info_buffer_.size()),
                                                &returnLength);

            if (status == STATUS_INFO_LENGTH_MISMATCH)
            {
                process_info_buffer_.resize(returnLength + 0x1000);
                continue;
            }

            if (!NT_SUCCESS(status))
                return false;

            break;
        }

        first_process_info_ =
            reinterpret_cast<PSYSTEM_PROCESS_INFORMATION>(process_info_buffer_.data());
        current_process_info_ = first_process_info_;
        current_thread_info_ = &current_process_info_->Threads[0];

        return true;
    }

    bool process_info::set_process(HANDLE process) noexcept
    {
        DWORD dwHandleInfo = 0;
        if (process == nullptr  ||
            not GetHandleInformation(process, &dwHandleInfo))
        {
            return false;
        }

        if (first_process_info_ == nullptr)
        {
            if (not refesh_Information())
            {
                return false;
            }
        }

        current_process_ = process;
        ULONG_PTR pid = GetProcessId(process);

        while (NEXT_SYSTEM_PROCESS_ENTRY(current_process_info_) != current_process_info_)
        {
            if (current_process_info_->UniqueProcessId == reinterpret_cast<void*>(pid))
            {
                break;
            }
            current_process_info_ = NEXT_SYSTEM_PROCESS_ENTRY(current_process_info_);
        }

        if (current_process_info_->UniqueProcessId != reinterpret_cast<void*>(pid))
        {
            current_process_info_ = first_process_info_;
            return false;
        }
        current_thread_index_ = 0;
        current_thread_info_ = &current_process_info_->Threads[0];

        return true;
    }

    
    bool process_info::set_thread(int tid) noexcept
    {
        if (first_process_info_ == nullptr)
        {
            return false;
        }

        current_thread_info_ = nullptr;

        for (int i{ 0 }; i < current_process_info_->NumberOfThreads; ++i)
        {
            if (current_process_info_->Threads[i].ClientId.UniqueThread == reinterpret_cast<void*>(ULONG_PTR(tid)))
            {
                current_thread_index_ = i;
                current_thread_info_ = &current_process_info_->Threads[i];
                break;
            }
        }

        if (current_thread_info_ == nullptr)
        {
            current_thread_index_ = 0;
            current_thread_info_ = &current_process_info_->Threads[0];
            return false;
        }

        return true;

    }

    bool process_info::first_thread() noexcept
    {
        if (!first_process_info_)
        {
            return false;
        }

        current_thread_index_ = 0;
         current_thread_info_  = &current_process_info_->Threads[0];

        return true;
    }
     
    bool process_info::next_thread() noexcept
    {
        if (!first_process_info_)
        {
            return false;
        }

        if (current_thread_index_ == current_process_info_->NumberOfThreads - 1)
        {
            return false;
        }

         current_thread_info_  = &current_process_info_->Threads[++current_thread_index_];

        return true;
    }

    bool process_info::get_thread_state(KTHREAD_STATE& state, KWAIT_REASON& reason) noexcept
    {
        if (!current_thread_info_)
        {
            return 0;
        }

        state = current_thread_info_->ThreadState;
        reason = current_thread_info_->WaitReason;

        return true;
    }

    #define MDWD(p) (uint32_t)((ULONG_PTR)p & 0xFFFFFFFF)

    void* process_info::get_teb() noexcept
    {
        if (!current_thread_info_)
        {
            return nullptr;
        }

        HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION, FALSE,
                                    MDWD(current_thread_info_->ClientId.UniqueThread));
        if (!hThread)
        {
            return nullptr;
        }

        THREAD_BASIC_INFORMATION tbi{0};
        auto ntRet = MyNtQueryInformationThread(hThread, THREADINFOCLASS::ThreadBasicInformation, &tbi,
                                                 sizeof(tbi), nullptr);

        CloseHandle(hThread);
        
        if (ntRet < 0)
        {
            return nullptr;
        }

        return tbi.TebBaseAddress;
    }

    bool process_info::is_thread_worker_thread() noexcept
    {
        //if (GetOSVersion() < g_Win10)
        //{
        //    // TEB_SAMETEB_FLAGS::LoaderWorker is Win10+ only

        //    return false;
        //}

        if (!current_thread_info_)
        {
            return false;
        }

        BYTE* teb = reinterpret_cast<BYTE*>(get_teb());
        if (!teb)
        {
            return false;
        }
        
        USHORT TebInfo = NULL;
        if (ReadProcessMemory(current_process_, teb + 0x17EE, &TebInfo, sizeof(TebInfo), nullptr))
        {
            return ((TebInfo & 0x2000) != 0);
        }

        return false;
    }

    uint32_t process_info::get_thread_id() noexcept
    {
        if (!current_thread_info_)
        {
            return 0;
        }

        return uint32_t(reinterpret_cast<ULONG_PTR>(current_thread_info_->ClientId.UniqueThread) & 0xFFFFFFFF);
    }

    bool process_info::is_thread_in_alertable_state()  noexcept
    {
        if (!current_thread_info_)
        {
            return false;
        }

        HANDLE hThread = OpenThread(THREAD_GET_CONTEXT, FALSE, MDWD(current_thread_info_->ClientId.UniqueThread));
        if (!hThread)
        {
            return false;
        }

        CONTEXT ctx{0};
        ctx.ContextFlags = CONTEXT_ALL;

        if (!GetThreadContext(hThread, &ctx))
        {
            CloseHandle(hThread);

            return false;
        }

        CloseHandle(hThread);

#ifdef _WIN64

        if (!ctx.Rip || !ctx.Rsp)
        {
            return false;
        }
        constexpr auto nt_ret_offset = 0x14;
        if (ctx.Rip == reinterpret_cast<DWORD64>(MyNtDelayExecution) + nt_ret_offset)  // NtDelayExecution
        {
            //if (GetOSVersion() == g_Win7)
            //{
            //    return (ctx.Rdi == TRUE);
            //}
            //else if (GetOSBuildVersion() <= g_Win10_1709)
            //{
            //    return (ctx.Rbx == TRUE);
            //}
            return (ctx.Rcx == TRUE);
        }
        else if (ctx.Rip ==
                 reinterpret_cast<DWORD64>(MyNtWaitForSingleObject) + nt_ret_offset)  // NtWaitForSingleObject
        {
            return (ctx.Rbx == TRUE);
        }
        else if (ctx.Rip == reinterpret_cast<DWORD64>(MyNtWaitForMultipleObjects) + nt_ret_offset ||
                 ctx.Rip == reinterpret_cast<DWORD64>(MyNtSignalAndWaitForSingleObject) +
                                nt_ret_offset)  // NtWaitForMultipleObjects &
                                                                         // NtSignalAndWaitForSingleObject
        {
            return (ctx.Rsi == TRUE);
        }
        else if (ctx.Rip == MyNtUserMsgWaitForMultipleObjectsEx + nt_ret_offset)  // NtUserMsgWaitForMultipleObjectsEx
        {
            uint32_t Flags = FALSE;
            if (ReadProcessMemory(current_process_, reinterpret_cast<void*>(ctx.Rsp + 0x28), &Flags,
                                  sizeof(Flags),
                                  nullptr))
            {
                return ((Flags & MWMO_ALERTABLE) != 0);
            }
        }

#else

        if (!ctx.Eip || !ctx.Esp)
        {
            return false;
        }

        uint32_t stack_buffer[6] = {0};
        if (!ReadProcessMemory(m_hCurrentProcess, ReCa<void*>(ctx.Esp), stack_buffer, sizeof(stack_buffer),
                               nullptr))
        {
            return false;
        }

        if (ctx.Eip == m_WaitFunctionReturnAddress[0])  // NtDelayExecution
        {
            if (GetOSVersion() == g_Win7)
            {
                return (stack_buffer[2] == TRUE);
            }
            else
            {
                return (stack_buffer[1] == TRUE);
            }
        }
        else if (ctx.Eip == m_WaitFunctionReturnAddress[1])  // NtWaitForSingleObject
        {
            if (GetOSVersion() == g_Win7)
            {
                return (stack_buffer[3] == TRUE);
            }
            else
            {
                return (stack_buffer[2] == TRUE);
            }
        }
        else if (ctx.Eip == m_WaitFunctionReturnAddress[2])  // NtWaitForMultipleObjects
        {
            if (GetOSVersion() == g_Win7)
            {
                return (stack_buffer[5] == TRUE);
            }
            else
            {
                return (stack_buffer[4] == TRUE);
            }
        }
        else if (ctx.Eip == m_WaitFunctionReturnAddress[3])  // NtSignalAndWaitForSingleObject
        {
            if (GetOSVersion() == g_Win7)
            {
                return (stack_buffer[4] == TRUE);
            }
            else
            {
                return (stack_buffer[3] == TRUE);
            }
        }
        else if (ctx.Eip == m_WaitFunctionReturnAddress[4])  // NtUserMsgWaitForMultipleObjectsEx
        {
            return ((stack_buffer[5] & MWMO_ALERTABLE) != 0);
        }

#endif

        return false;
    }

}