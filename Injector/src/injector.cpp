// #include "injector/injector.hpp"

// #include <filesystem>
// #include <fstream>
// #include <memory>
// #include <string>
// #include <string_view>
// #include <variant>
// #include <vector>

// #include "InsomniaCore/nt/process.hpp"
// #include "InsomniaCore/nt/snapshot.hpp"
// #include "InsomniaCore/pe/pe.hpp"
// #include "injector/core/context.hpp"
// #include "injector/core/execution_method.hpp"
// #include "injector/core/options.hpp"
// #include "injector/core/process_context.hpp"

// namespace insomnia::injector
// {

//  template <class... Ts>
//  struct overloaded : Ts...
//  {
//    using Ts::operator()...;
//  };
//  template <class... Ts>
//  overloaded(Ts...) -> overloaded<Ts...>;

//  std::wstring wname;

//  auto search_process(std::unique_ptr<ProcessesSnapshot> ctx, Process& process)
//      -> std::unique_ptr<ProcessesSnapshot>
//  {
//    for (auto* p = ctx->process_first(); p != nullptr; p = ctx->process_next())
//    {
//      if (std::visit(overloaded{[&](int pid) { return ctx->get_process_id() == pid; },
//                                [&](std::string& name)
//                                {
//                                  if (ctx->get_current_process()->ImageName.Length != name.length())
//                                    return false;
//                                  if (wname.empty())
//                                  {
//                                    wname.resize(MultiByteToWideChar(CP_UTF8, 0, name.c_str(), name.length(),
//                                                                     nullptr, 0));
//                                    MultiByteToWideChar(CP_UTF8, 0, name.data(), name.length(), wname.data(),
//                                                        wname.length());
//                                  }
//                                  std::wstring_view current_process_name =
//                                      std::wstring_view(ctx->get_current_process()->ImageName.Buffer);
//                                  return wname == current_process_name;
//                                },
//                                [&](std::filesystem::path& path) { return false; }},
//                     process))
//        return ctx;
//    }
//    return nullptr;
//  }

//  auto verify_dll(DllFile& dll)
//  {
//    return std::visit(overloaded{[](std::vector<std::uint8_t>& dll)
//                                 {
//                                   if (dll.size() < 0x1000)
//                                     return false;
//                                   Pe::Pe64File pe(dll.data());
//                                   return pe.headers().valid();
//                                 },
//                                 [](std::filesystem::path& dll)
//                                 {
//                                   if (!std::filesystem::exists(dll))
//                                     return false;
//                                   std::vector<std::uint8_t> dll_buffer(0x1000);

//                                   std::ifstream dll_file(dll, std::ios::binary | std::ios::ate);
//                                   if (!dll_file.is_open())
//                                     return false;
//                                   auto size = dll_file.tellg();
//                                   if (size < 0x1000)
//                                     return false;
//                                   dll_file.seekg(0, std::ios::beg);
//                                   dll_file.read(reinterpret_cast<char*>(dll_buffer.data()), size);
//                                   Pe::Pe64File pe(dll_buffer.data());
//                                   return pe.headers().valid();
//                                 }},
//                      dll);
//  }

//  auto make_injection(InjectionType type) -> std::unique_ptr<InjectionMode>
//  {
//    switch (type)
//    {
//      case InjectionType::LoadLibraryExW:
//        return std::make_unique<LoadLibraryMode>();
//      case InjectionType::ManualMap:
//        return std::make_unique<ManualMapMode>();
//    }
//    return nullptr;
//  }

//  auto make_execution(ExecutionType type) -> std::unique_ptr<ExecutionMethod>
//  {
//    switch (type)
//    {
//      case ExecutionType::NtCreateThreadEx:
//        return std::make_unique<NtCreateThreadExMethod>();
//      case ExecutionType::ThreadHijack:
//        return std::make_unique<ThreadHijackMethod>();
//    }
//    return nullptr;
//  }

//  auto inject(Process process, DllFile dll, InjectionType injType, ExecutionType execType,
//              OptionsType options) -> bool
//  {
//    auto proc = search_process(ProcessesSnapshot::create(), process);
//    if (proc == nullptr)
//      throw std::runtime_error("Process not found");

//    if (not verify_dll(dll))
//      throw std::runtime_error("Invalid dll");


//  }
// }  // namespace insomnia::injector