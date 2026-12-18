//#include "InsomniaCore/external/phnt/phnt.h"
//#include "injector/core/execution_method.hpp"
//#include "injector/core/remote_data.hpp"
//#include "injector/core//context.hpp"
//
//#include <InsomniaCore/nt/api.hpp>
//#include <InsomniaCore/nt//memory.hpp>
//#include <InsomniaCore/nt/snapshot.hpp>
//#include <InsomniaCore/nt/process.hpp>
//#include <InsomniaCore/nt//thread.hpp>
//
//#include <asmjit/asmjit.h>
//#include <vector>
//
//namespace insomnia::injector 
//{
//
//    auto CreateShellCode(void* data, std::uintptr_t original_rip) -> std::vector<std::uint8_t>
//    {
//        using namespace asmjit;
//        using namespace asmjit::x86;
//
//        CodeHolder code;
//        code.init(Environment::host());
//
//        Assembler a(&code);
//
//        auto data_ptr_label = a.new_label();
//        Label original_rip_label = a.new_label();
//
//        // =========================================================
//        // Save Register
//        // =========================================================
//        a.push(r13);
//        a.push(r12);
//        a.push(rbx);
//        a.push(rbp);
//        a.pushfq();
//        a.push(r11); a.push(r10); a.push(r9); a.push(r8);
//        a.push(rdx); a.push(rcx); a.push(rax);
//
//        // =========================================================
//        // state = Executing
//        // =========================================================
//        a.mov(r13, qword_ptr(data_ptr_label));
//        a.mov(byte_ptr(r13, offsetof(RemoteData, state)), Imm(static_cast<int>(RemoteState::Executing)));
//
//        // =========================================================
//        // Stack alignment (ABI safe)
//        // =========================================================
//        a.mov(r12, rsp);         // backup rsp
//        a.and_(rsp, Imm(-16));  // align
//        a.sub(rsp, 0x20);       // shadow space
//
//        // =========================================================
//        // Load function & argument
//        // =========================================================
//        a.mov(rax, qword_ptr(r13, offsetof(RemoteData, routine_fn)));
//        a.mov(rbx, qword_ptr(r13, offsetof(RemoteData, routine_arg)));
//
//        // rcx = arg
//        a.mov(rcx, rbx);
//
//        // call fn
//        a.call(rax);
//
//        // restore stack
//        a.mov(rsp, r12);
//
//        // =========================================================
//        // LastError = gs:[TEB+0x68]
//        // =========================================================
//        {
//            auto teb = ptr(0x30);
//            teb.set_segment(x86::gs);
//            a.mov(rax, teb);
//            a.mov(eax, dword_ptr(rax, 0x68));
//            a.mov(dword_ptr(r13, offsetof(RemoteData, win32_error)), eax);
//        }
//
//        // =========================================================
//        // state = ExecutionFinished
//        // =========================================================
//        a.mov(byte_ptr(r13, offsetof(RemoteData, state)),
//              Imm(static_cast<int>(RemoteState::ExecutionFinished)));
//
//        // =========================================================
//        // Restore Register
//        // =========================================================
//        a.pop(rax); a.pop(rcx); a.pop(rdx);
//        a.pop(r8); a.pop(r9); a.pop(r10); a.pop(r11);
//        a.popfq();
//        a.pop(rbp);
//        a.pop(rbx);
//        a.pop(r12);
//        a.pop(r13);
//
//        // =========================================================
//        // Epilogue
//        // =========================================================
//        a.jmp(ptr(original_rip_label));
//
//        a.align(AlignMode::kData, 0x10);
//        a.bind(data_ptr_label);
//        a.embed_uint64(reinterpret_cast<std::uint64_t>(data));
//        a.bind(original_rip_label);
//        a.embed_uint64(original_rip);
//
//        // =========================================================
//        // Finalize
//        // =========================================================
//        code.flatten();
//
//        std::vector<std::uint8_t> shellcode(code.code_size());
//        code.copy_flattened_data(shellcode.data(), shellcode.size());
//
//        return shellcode;
//
//    }
//
//    auto ThreadHijackMethod::Execute(const InjectorContext& context, void* start_routine, void* argument) -> bool
//    {
//        using namespace insomnia;
//
//        nt::process::snapshot snap{};
//
//        if (!snap.refresh())
//           { return false;}
//
//        auto* process_info = nt::process::find(snap,GetProcessId(context.process));
//        if (process_info == nullptr) { return false; }
//
//        uint32_t thread_id = 0;
//        const auto current_thread_id = static_cast<DWORD64>(GetCurrentThreadId());
//        const SYSTEM_THREAD_INFORMATION* thread_info = nullptr;
//
//        for (const auto& thread : nt::thread::get(process_info))
//        {
//          const auto this_thread_id = reinterpret_cast<DWORD64>(thread.ClientId.UniqueThread);
//            if (this_thread_id == current_thread_id) continue;
//            if (thread.WaitReason == KWAIT_REASON::WrQueue) continue;
//            if (thread.ThreadState != KTHREAD_STATE::Running) continue;
//            //is worker thread
//            //is_thread_in_alertable_state
//            //if (!nt::thread::is_alertable(process, thread)) continue;
//
//            thread_id = reinterpret_cast<std::uintptr_t>(thread.ClientId.UniqueThread) & 0xFFFFFFFF;
//            thread_info = &thread;
//            break;
//        }
//
//        if (thread_id == 0)
//        {
//            return false;
//        }
//
//        HANDLE hThread = nt::api::open_thread(thread_info->ClientId, THREAD_SET_CONTEXT | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME);
//        
//        if (hThread == nullptr)
//        {
//            return false; 
//        }
//
//        if (nt::api::suspend_thread(hThread) == (uint32_t)-1)
//        {
//            CloseHandle(hThread);
//            return false;
//        }
//
//        CONTEXT OldContext{};
//        OldContext.ContextFlags = CONTEXT_CONTROL;
//
//	if (not nt::api::get_thread_context(hThread, &OldContext))
//        {
//            nt::api::resume_thread(hThread);
//            CloseHandle(hThread);
//            return false;
//        }
//
//        RemoteData remote_data{};
//        remote_data.routine_fn = start_routine;
//        remote_data.routine_arg = argument;
//        nt::memory::virtual_memory pRemoteData{context.process, sizeof(RemoteData), PAGE_READWRITE};
//        auto shell_code = CreateShellCode(pRemoteData.get(), OldContext.Rip);
//        nt::memory::virtual_memory pShellCode{context.process, shell_code.size(), PAGE_READWRITE};
//
//        if (!pShellCode || !pRemoteData)
//        {
//            CloseHandle(hThread);
//            return false;
//        }
//
//
//        if (not pShellCode.write(shell_code.data(), shell_code.size()) ||
//            not pRemoteData.write(&remote_data, sizeof(remote_data)))
//        {
//            CloseHandle(hThread);
//            return false;
//        }
//
//        if (not nt::api::virtual_protect_ex(context.process, pShellCode.get(), pShellCode.size(), PAGE_EXECUTE_READ, nullptr))
//        {
//            CloseHandle(hThread);
//            return false;
//        }
//
//        const uint32_t OldRip = OldContext.Rip;
//        OldContext.Rip = pShellCode.get<decltype(OldContext.Rip)>();
//
//        if (not nt::api::set_thread_context(hThread, &OldContext))
//        {
//
//            nt::api::resume_thread(hThread);
//            CloseHandle(hThread);
//            return false;
//        }
//
//        if (nt::api::resume_thread(hThread) == (uint32_t)-1)
//        {
//
//#ifdef _WIN64
//            OldContext.Rip = OldRip;
//#else
//            OldContext.Eip = OldEIP;
//#endif
//            nt::api::set_thread_context(hThread, &OldContext);
//            nt::api::resume_thread(hThread);
//            CloseHandle(hThread);
//            return false;
//        }
//
//        PostThreadMessageW(thread_id, WM_NULL, 0, 0);
//        Sleep(50);
//
//        RemoteData wait_data{};
//        while (true)
//        {
//            const auto ret = nt::api::read_process_memory(context.process, pRemoteData.get(), &wait_data, sizeof(wait_data));
//        
//            if (ret && wait_data.state == RemoteState::ExecutionFinished)
//            {
//                break;
//            }
//            Sleep(1);
//        }
//
//        return wait_data.state == RemoteState::ExecutionFinished;
//    }
//
//}