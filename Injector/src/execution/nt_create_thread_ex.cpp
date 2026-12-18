

// #include "injector/core/context.hpp"
// #include "injector/core/execution_method.hpp"
// #include "injector/core/remote_data.hpp"

// #include <asmjit/asmjit.h>

// #include <InsomniaCore/external/lazy_importer/lazy_importer.hpp>
// #include <InsomniaCore/external/nt_wrapper/sys/processes.hpp>
// #include <cstddef>
// #include <cstdint>
// #include <vector>

// #include "InsomniaCore/nt/api.hpp"
// #include "InsomniaCore/nt/memory.hpp"

// namespace insomnia::injector
// {

// //   auto GetNtdllBase() -> void*
// //   {
// //     std::vector<std::uint8_t> arr(0x100000);
// //     auto processs = ntw::sys::processes(arr);

// //     for (auto& p : *processs)
// //     {
// //       p.threads();
// //     }
// // #ifdef _M_X64
// //     auto teb = reinterpret_cast<PTEB>(__readgsqword(0x30));
// // #else
// //     auto teb = reinterpret_cast<PTEB>(__readfsuint32_t(0x18));
// // #endif

// //     constexpr auto cc = offsetof(PEB, ImageBaseAddress);
// //     PPEB peb = teb->ProcessEnvironmentBlock;
// //     PPEB_LDR_DATA ldr = peb->Ldr;
// //     LIST_ENTRY list = ldr->InLoadOrderModuleList;

// //     if (list.Flink == nullptr || list.Flink->Flink == nullptr || list.Flink->Flink->Flink == nullptr)
// //     {
// //       return nullptr;
// //     }
// //     auto ldr_data_table = reinterpret_cast<PLDR_DATA_TABLE_ENTRY>(&list.Flink->Flink->Flink);
// //     return ldr_data_table->DllBase;
// //   }

// //   auto GetExport(void* module, std::string_view name) -> void*
// //   {
// //     Pe::Pe64Module pe(module);  // NOLINT

// //     for (const auto& exports : pe.exports())
// //     {
// //       if (exports.has_name() and name == exports.name())
// //       {
// //         return exports.address();
// //       }
// //     }

// //     return nullptr;
// //   }

// //   auto GetSyscallId(void* fn) -> std::uint32_t
// //   {
// //     auto* p = reinterpret_cast<std::uint8_t*>(fn);

// //     // cari opcode: B8 xx xx xx xx
// //     if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8)
// //     {
// //       return *reinterpret_cast<std::uint32_t*>(p + 4);
// //     }

// //     // fallback scan
// //     for (int i = 0; i < 20; ++i)
// //     {
// //       if (p[i] == 0xB8)
// //         return *reinterpret_cast<std::uint32_t*>(p + i + 1);
// //     }

// //     return 0;
// //   }

// //   template <typename Fn>
// //   Fn MakeSyscall(void* stub, std::uint32_t syscall_id)
// //   {
// //     std::array<std::uint8_t, 11> shell_code = {
// //         0x4C, 0x8B, 0xD1,        // mov r10, rcx
// //         0xB8, 0,    0,    0, 0,  // mov eax, syscall_id
// //         0x0F, 0x05,              // syscall
// //         0xC3                     // ret
// //     };

// //     *reinterpret_cast<std::uint32_t*>(&shell_code[4]) = syscall_id;
// //     memcpy(stub, shell_code.data(), shell_code.size());

// //     // VirtualProtect(stub, shell_code.size(), PAGE_EXECUTE_READ, nullptr);
// //     return reinterpret_cast<Fn>(stub);
// //   }

//  auto CreateShellCode(int fake_thread_id) -> std::vector<std::uint8_t>
//  {
//    using namespace asmjit;
//    using namespace asmjit::x86;

//    CodeHolder code;
//    code.init(Environment::host());

//    Assembler a(&code);

//    // =========================================================
//    // Prologue
//    // =========================================================
//    // rsi = RemoteData*
//    a.mov(rsi, rcx);

//    // =========================================================
//    // TEB = gs:[0x30]
//    // =========================================================
//    {
//      auto teb = ptr(0x30); teb.set_segment(x86::gs);
//      a.mov(rax, teb);
//    }

//    // =========================================================
//    // state = Executing
//    // =========================================================
//    a.mov(byte_ptr(rsi, offsetof(RemoteData, state)), Imm(static_cast<int>(RemoteState::Executing)));

//    // =========================================================
//    // Fake Thread ID (optional)
//    // =========================================================
//    if (fake_thread_id != 0)
//    {
//      // simpan original thread id ke rbx
//      a.mov(r15d, dword_ptr(rax, 0x48));

//      // set fake
//      a.mov(dword_ptr(rax, 0x48), Imm(fake_thread_id));
//    }

//    // =========================================================
//    // Stack alignment (ABI safe)
//    // =========================================================
//    a.mov(r8, rsp);         // backup rsp
//    a.and_(rsp, Imm(-16));  // align
//    a.sub(rsp, 0x20);       // shadow space

//    // =========================================================
//    // Load function & argument
//    // =========================================================
//    a.mov(rax, qword_ptr(rsi, offsetof(RemoteData, routine_fn)));
//    a.mov(rbx, qword_ptr(rsi, offsetof(RemoteData, routine_arg)));

//    // rcx = arg
//    a.mov(rcx, rbx);

//    // call fn
//    a.call(rax);

//    // restore stack
//    a.mov(rsp, r8);

//    // =========================================================
//    // LastError = gs:[TEB+0x68]
//    // =========================================================
//    {
//      auto teb = ptr(0x30);
//      teb.set_segment(x86::gs);
//      a.mov(rax, teb);
//      a.mov(eax, dword_ptr(rax, 0x68));
//      a.mov(dword_ptr(rsi, offsetof(RemoteData, win32_error)), eax);
//    }

//    // =========================================================
//    // Restore Thread ID
//    // =========================================================
//    if (fake_thread_id != 0)
//    {
//      a.mov(dword_ptr(rax, 0x48), r15d);
//    }

//    // =========================================================
//    // state = ExecutionFinished
//    // =========================================================
//    a.mov(byte_ptr(rsi, offsetof(RemoteData, state)), Imm(static_cast<int>(RemoteState::ExecutionFinished)));

//    // =========================================================
//    // Epilogue
//    // =========================================================
//    a.ret();

//    // =========================================================
//    // Embedded data
//    // =========================================================
//    a.align(AlignMode::kData, 16);

//    // =========================================================
//    // Finalize
//    // =========================================================
//    code.flatten();

//    std::vector<std::uint8_t> shellcode(code.code_size());
//    code.copy_flattened_data(shellcode.data(), shellcode.size());

//    return shellcode;
//  }

//  auto NtCreateThreadExMethod::Execute(const InjectorContext& context, void* start_routine, void* argument) -> bool
//  {
//    RemoteData data{};
//    data.routine_fn = start_routine;
//    data.routine_arg = argument;

//    auto shell_code = CreateShellCode(0);

//    insomnia::nt::memory::virtual_memory pShellCode{context.process, shell_code.size()};
//    insomnia::nt::memory::virtual_memory pRemoteData{context.process, sizeof(data)};

//    if (not pShellCode || not pRemoteData)
//      return false;

//    if (not pShellCode.write(shell_code.data(), shell_code.size()) ||
//        not pRemoteData.write(&data, sizeof(data)))
//      return false;

//    if (not insomnia::nt::api::virtual_protect_ex(context.process, pShellCode.get(), pShellCode.size(),
//                                                  PAGE_EXECUTE_READ, nullptr))
//      return false;

//    HANDLE hThread = insomnia::nt::api::create_thread_ex(context.process, pShellCode.get<LPTHREAD_START_ROUTINE>(),
//                                                         pRemoteData.get<LPVOID>());

//    if (hThread == nullptr)
//    {
//      return false;
//    }

//    WaitForSingleObject(hThread, INFINITE);

//    RemoteData result_data{};
//    pRemoteData.read(&result_data, sizeof(result_data));

//    CloseHandle(hThread);
//    return true;
//  };
// }  // namespace Insomnia::injector