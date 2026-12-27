#include "arguments.hpp"

#include <charconv>
#include <cwctype>
#include <limits>
#include <string>

namespace vein::cli
{

namespace
{

auto normalize(std::wstring_view value) -> std::wstring
{
  std::wstring out;
  out.reserve(value.size());
  const auto prefix = value.find_first_not_of(L'-');
  const auto first_option_char = prefix == std::wstring_view::npos ? value.size() : prefix;
  for (std::size_t i = 0; i < value.size(); ++i)
  {
    const wchar_t ch = value[i];
    if (i >= first_option_char && ch == L'-')
      out.push_back(L'_');
    else
      out.push_back(static_cast<wchar_t>(std::towlower(ch)));
  }
  return out;
}

auto parse_unsigned(std::wstring_view text, std::uint64_t& value) -> bool
{
  int base = 10;
  if (text.size() > 2 && text[0] == L'0' && (text[1] == L'x' || text[1] == L'X'))
  {
    text.remove_prefix(2);
    base = 16;
  }
  if (text.empty())
    return false;

  std::string narrow;
  narrow.reserve(text.size());
  for (const wchar_t ch : text)
  {
    if (ch > 0x7f)
      return false;
    narrow.push_back(static_cast<char>(ch));
  }

  const auto [end, ec] = std::from_chars(narrow.data(), narrow.data() + narrow.size(), value, base);
  return ec == std::errc{} && end == narrow.data() + narrow.size();
}

auto narrow_ascii(std::wstring_view value) -> std::string
{
  std::string out;
  out.reserve(value.size());
  for (const wchar_t ch : value)
    out.push_back(ch >= 0 && ch <= 0x7f ? static_cast<char>(ch) : '?');
  return out;
}

auto parse_method(std::wstring_view value, InjectionType& method) -> bool
{
  const auto name = normalize(value);
  if (name == L"load_library_x" || name == L"loadlibraryx")
    method = InjectionType::LoadLibraryX;
  else if (name == L"manual_map" || name == L"manualmap")
    method = InjectionType::ManualMap;
  else if (name == L"load_library_exw" || name == L"loadlibraryexw")
    method = InjectionType::LoadLibraryExW;
  else if (name == L"ldr_load_dll" || name == L"ldrloaddll")
    method = InjectionType::LdrLoadDll;
  else if (name == L"ldrp_load_dll" || name == L"ldrploaddll")
    method = InjectionType::LdrpLoadDll;
  else if (name == L"ldrp_load_dll_internal" || name == L"ldrploaddllinternal")
    method = InjectionType::LdrpLoadDllInternal;
  else
    return false;
  return true;
}

auto parse_execution(std::wstring_view value, ExecutionType& execution_type) -> bool
{
  const auto name = normalize(value);
  if (name == L"nt_create_thread_ex" || name == L"ntcreatethreadex")
    execution_type = ExecutionType::NtCreateThreadEx;
  else if (name == L"thread_hijack" || name == L"threadhijack")
    execution_type = ExecutionType::ThreadHijack;
  else
    return false;
  return true;
}

auto parse_option(std::wstring_view value, ManualMapOptions& option) -> bool
{
  const auto name = normalize(value);
  if (name == L"map_from_memory")
    option = ManualMapOptions::MapFromMemory;
  else if (name == L"shift_module_base")
    option = ManualMapOptions::ShiftModuleBase;
  else if (name == L"no_resolve_import")
    option = ManualMapOptions::NoResolveImport;
  else if (name == L"no_resolve_delay_import")
    option = ManualMapOptions::NoResolveDelayImport;
  else if (name == L"no_execute_tls" || name == L"no_excute_tls")
    option = ManualMapOptions::NoExcuteTls;
  else if (name == L"no_enable_exceptions")
    option = ManualMapOptions::NoEnableExceptions;
  else if (name == L"no_set_page_protections")
    option = ManualMapOptions::NoSetPageProtections;
  else if (name == L"no_run_dll_main" || name == L"no_run_dllmain")
    option = ManualMapOptions::NoRunDllMain;
  else if (name == L"run_under_ldr_lock")
    option = ManualMapOptions::RunUnderLdrLock;
  else if (name == L"clean_data_dir")
    option = ManualMapOptions::CleanDataDir;
  else
    return false;
  return true;
}

}  // namespace

auto parse_arguments(std::span<const std::wstring_view> args) -> ParseResult
{
  ParseResult result{};
  auto& parsed = result.arguments;

  for (std::size_t i = 0; i < args.size(); ++i)
  {
    const auto flag = normalize(args[i]);
    if (flag == L"-help" || flag == L"--help" || flag == L"-h")
    {
      parsed.help = true;
      continue;
    }
    if (flag == L"-verbose" || flag == L"--verbose")
    {
      parsed.verbose = true;
      continue;
    }
    if (flag == L"-unload" || flag == L"--unload")
    {
      parsed.unload = true;
      continue;
    }
    if (flag == L"-full_memory" || flag == L"--full_memory" || flag == L"-full-memory" || flag == L"--full-memory")
    {
      parsed.full_memory = true;
      continue;
    }

    if (flag != L"-pid" && flag != L"--pid" && flag != L"-name" && flag != L"--name" && flag != L"-path" &&
        flag != L"--path" && flag != L"-base" && flag != L"--base" && flag != L"-method" && flag != L"--method" &&
        flag != L"-execution" && flag != L"--execution" && flag != L"-timeout" && flag != L"--timeout" &&
        flag != L"-user_data" && flag != L"--user_data" && flag != L"-user-data" && flag != L"--user-data" &&
        flag != L"-load_flags" && flag != L"--load_flags" && flag != L"-load-flags" && flag != L"--load-flags" &&
        flag != L"-option" && flag != L"--option" && flag != L"-no_option" && flag != L"--no_option" &&
        flag != L"-no-option" && flag != L"--no-option")
    {
      result.error = "unknown argument: " + narrow_ascii(args[i]);
      return result;
    }
    if (i + 1 >= args.size() || args[i + 1].empty() || args[i + 1].front() == L'-')
    {
      result.error = "missing value for " + narrow_ascii(args[i]);
      return result;
    }

    const auto value = args[++i];
    std::uint64_t numeric = 0;
    if (flag == L"-pid" || flag == L"--pid")
    {
      if (parsed.target_kind != TargetKind::None)
      {
        result.error = "specify exactly one of -pid or -name";
        return result;
      }
      if (!parse_unsigned(value, numeric) || numeric == 0 || numeric > std::numeric_limits<std::uint32_t>::max())
      {
        result.error = "-pid must be a non-zero 32-bit decimal or hexadecimal value";
        return result;
      }
      parsed.target_kind = TargetKind::Pid;
      parsed.pid = static_cast<std::uint32_t>(numeric);
    }
    else if (flag == L"-name" || flag == L"--name")
    {
      if (parsed.target_kind != TargetKind::None)
      {
        result.error = "specify exactly one of -pid or -name";
        return result;
      }
      parsed.target_kind = TargetKind::Name;
      parsed.target_name = value;
    }
    else if (flag == L"-path" || flag == L"--path")
      parsed.path = value;
    else if (flag == L"-base" || flag == L"--base")
    {
      if (!parse_unsigned(value, numeric) || numeric == 0 || numeric > std::numeric_limits<std::uintptr_t>::max())
      {
        result.error = "-base must be a non-zero value that fits the host pointer width";
        return result;
      }
      parsed.base = static_cast<std::uintptr_t>(numeric);
      parsed.base_explicit = true;
    }
    else if (flag == L"-method" || flag == L"--method")
    {
      if (!parse_method(value, parsed.method))
      {
        result.error = "unknown injection method";
        return result;
      }
    }
    else if (flag == L"-execution" || flag == L"--execution")
    {
      if (!parse_execution(value, parsed.execution_type))
      {
        result.error = "unknown execution type";
        return result;
      }
    }
    else if (flag == L"-timeout" || flag == L"--timeout")
    {
      if (!parse_unsigned(value, numeric) || numeric > std::numeric_limits<std::uint32_t>::max())
      {
        result.error = "-timeout must be a non-negative 32-bit integer in milliseconds";
        return result;
      }
      parsed.timeout_ms = static_cast<std::uint32_t>(numeric);
    }
    else if (flag == L"-user_data" || flag == L"--user_data" || flag == L"-user-data" || flag == L"--user-data" ||
             flag == L"-load_flags" || flag == L"--load_flags" || flag == L"-load-flags" || flag == L"--load-flags")
    {
      if (!parse_unsigned(value, numeric))
      {
        result.error = "numeric option value is invalid";
        return result;
      }
      if (flag == L"-user_data" || flag == L"--user_data" || flag == L"-user-data" || flag == L"--user-data")
      {
        if (numeric > std::numeric_limits<std::uintptr_t>::max())
        {
          result.error = "-user-data does not fit in the host pointer width";
          return result;
        }
        parsed.user_data = static_cast<std::uintptr_t>(numeric);
      }
      else
      {
        if (numeric > std::numeric_limits<std::uint32_t>::max())
        {
          result.error = "-load-flags must fit in 32 bits";
          return result;
        }
        parsed.load_flags = static_cast<std::uint32_t>(numeric);
      }
    }
    else
    {
      ManualMapOptions option{};
      if (!parse_option(value, option))
      {
        result.error = "unknown ManualMap option";
        return result;
      }
      if (!parsed.options_explicit)
      {
        parsed.options = kDefaultManualMapOptions;
        parsed.options_explicit = true;
      }
      parsed.options = flag == L"-option" || flag == L"--option" ? set_option(parsed.options, option)
                                                                 : unset_option(parsed.options, option);
    }
  }

  if (parsed.help)
    return result;
  if (parsed.target_kind == TargetKind::None)
  {
    result.error = "one of -pid or -name is required";
    return result;
  }
  if (parsed.target_kind == TargetKind::Name && parsed.target_name.empty())
  {
    result.error = "-name must not be empty";
    return result;
  }
  if (parsed.base_explicit && !parsed.unload)
  {
    result.error = "-base is only valid in -unload mode";
    return result;
  }
  if (parsed.unload && parsed.base_explicit && !parsed.path.empty())
  {
    result.error = "specify only one of -path or -base in -unload mode";
    return result;
  }
  if (parsed.unload && parsed.base_explicit)
  {
    if (parsed.target_kind == TargetKind::None)
    {
      result.error = "one of -pid or -name is required";
      return result;
    }
  }
  else if (parsed.path.empty())
  {
    result.error = "-path is required";
    return result;
  }
  if (parsed.full_memory && parsed.unload)
  {
    result.error = "-full-memory cannot be combined with -unload";
    return result;
  }
  if (parsed.full_memory && parsed.method != InjectionType::ManualMap)
  {
    result.error = "-full-memory requires -method manual_map";
    return result;
  }
  return result;
}

auto usage() -> std::string_view
{
  return R"(Usage:
  vein.exe (-pid <pid> | -name <process.exe>) -path <dll> -method <method> [injection options]
  vein.exe -unload (-pid <pid> | -name <process.exe>) (-path <dll> | -base <image_base>) [-timeout <milliseconds>]

Target:
  -pid <pid>                 Process ID (decimal or 0x-prefixed hexadecimal)
  -name <process.exe>        Case-insensitive exact process image name; ambiguous names fail

Injection:
  -method <name>             load_library_x (default), manual_map, load_library_exw,
                             ldr_load_dll, ldrp_load_dll, ldrp_load_dll_internal
  -full-memory               Read the DLL into memory and inject ManualMap via Image::from_memory
                             (requires -method manual_map; loader methods stay file-backed)
  -execution <name>          nt_create_thread_ex (default) or thread_hijack
  -path <dll>                DLL file to inject, or exact path of a loaded DLL with -unload
  -base <image_base>         Optional -unload selector: mapped image base (works for memory-only DLLs)
  -timeout <milliseconds>    Timeout (default: 5000)
  -user-data <value>         DllMain lpReserved value (decimal or 0x-prefixed hexadecimal)
  -load-flags <value>        LoadLibraryExW flags (decimal or 0x-prefixed hexadecimal)
  -option <name>             Enable a ManualMap option (starts from Vein defaults)
  -no-option <name>          Disable a ManualMap option (starts from Vein defaults)
  -unload                    Unload a loader-managed DLL or a ManualMap image tracked in the target
  -verbose                   Print Vein diagnostic messages to stderr
  -help                      Show this help
)";
}

}  // namespace vein::cli
