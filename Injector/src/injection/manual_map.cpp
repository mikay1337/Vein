//#include "Injector/core/context.hpp"
//#include "Injector/core/injection_mode.hpp"
//#include "Injector/manual_map/manual_map_module.hpp"
//#include "InsomniaCore/external/phnt/phnt.h"
//#include "InsomniaCore/nt/memory.hpp"
//
//
//namespace insomnia::injector
//{
//
//  auto ManualMapMode::Inject(const InjectorContext& ctx) -> bool
//  {
//    insomnia::nt::memory::virtual_memory pShellCode{};
//    ShellCodeBuilder builder{};
//    builder.make_module<ManualMapModule>(std::span<std::uint8_t>((std::uint8_t*)ctx.dll_raw.data(), ctx.dll_raw.size()));
//    builder.finalize();
//    pShellCode.allocate(builder.code_size(), PAGE_EXECUTE_READ);
//    builder.relocate_to_base(pShellCode.get<std::uintptr_t>());
//    builder.copy_flattened_data(pShellCode.get(), builder.code_size());
//    insomnia::nt::api::virtual_protect_ex(ctx.process, pShellCode.get(builder.get_data_section_offset()),
//                                          builder.get_data_section_size(), PAGE_READWRITE, nullptr);
//
//    ctx.execution->Execute(ctx, builder.get_module_address("ManualMap"), nullptr);
//
//    return false;
//  }
//}  // namespace insomnia::injector