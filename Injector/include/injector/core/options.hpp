#ifndef INSOMNIANEXT_CORE_OPTIONS_HPP
#define INSOMNIANEXT_CORE_OPTIONS_HPP

#include <cstdint>
#include <utility>

namespace insomnia::injector
{
    using OptionsType = unsigned int;

    enum class CloackOptions : std::uint8_t
    {
        EraseHeader = 0,
        FakeHeader,
        UnlinkFromPeb,
        ThreadCreatedCloacked,
        ScrableDllName,
        LoadDllCopy,
        HijackHandle,
    };

    enum class ThreadCreationOptions : std::uint8_t
    {
        FakeStartAddress = 8,
        HideFromDebugger,
        SkipThreadAttach,
        FakeTebClientId,
    };

    enum class ManualMapOptions : std::uint8_t
    {
        MapFromMemory = 12,
        ShiftModuleBase,
        NoResolveImport,
        NoResolveDelayImport,
        NoExcuteTls,
        NoEnableExceptions,
        NoSetPageProtections,
        NoRunDllMain,
        RunUnderLdrLock,
        CleanDataDir,
        LinkModule
    };

    template <class... Args>
    constexpr auto set_option(OptionsType opt, Args&&... args) -> OptionsType
    {
        ((opt |= (1 << static_cast<OptionsType>(std::forward<Args>(args)))), ...);
        return opt;
    }

    template <class... Args>
    constexpr auto unset_option(OptionsType opt, Args&&... args) -> OptionsType
    {
        ((opt &= ~(1 << static_cast<OptionsType>(std::forward<Args>(args)))), ...);
        return opt;
    }

    template <class... Args>
    constexpr auto make_options(Args&&... args) -> OptionsType
    {
      return set_option(0, std::forward<Args>(args)...);
    }

    constexpr auto has_option(OptionsType opt, auto opts) -> bool
    {
        return (opt & (1 << static_cast<OptionsType>(opts))) != 0;
    }

}  // namespace Insomnia::injector

#endif  // INSOMNIANEXT_CORE_OPTIONS_HPP