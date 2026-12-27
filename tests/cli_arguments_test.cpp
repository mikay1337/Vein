#include <array>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <print>
#include <span>
#include <string_view>
#include <vector>

#include "tools/vein_cli/arguments.hpp"
#include "tools/vein_cli/meta_cave.hpp"

namespace
{

int g_failures = 0;

void check(bool condition, std::string_view message)
{
  if (condition)
    std::println("  [ok] {}", message);
  else
  {
    std::println("  [FAIL] {}", message);
    ++g_failures;
  }
}

auto parse(std::initializer_list<std::wstring_view> args) -> vein::cli::ParseResult
{
  return vein::cli::parse_arguments(std::span<const std::wstring_view>(args.begin(), args.size()));
}

void test_pid_manual_map()
{
  const auto parsed = parse({L"-pid", L"0x4d2", L"-method", L"manual-map", L"-path", L"some_path/inject.dll"});
  check(parsed.success(), "PID/manual-map example parses");
  check(parsed.arguments.target_kind == vein::cli::TargetKind::Pid && parsed.arguments.pid == 1234,
        "hexadecimal PID parses");
  check(parsed.arguments.method == vein::InjectionType::ManualMap, "method accepts case-insensitive hyphen spelling");
  check(parsed.arguments.path == L"some_path/inject.dll", "DLL path is preserved");
  check(parsed.arguments.options == 0 && !parsed.arguments.options_explicit,
        "unspecified options preserve Vein default resolution");
}

void test_name_and_explicit_options()
{
  const auto parsed = parse({L"-name", L"notepad.exe", L"-path", L"inject.dll", L"-option", L"shift-module-base",
                             L"-no-option", L"clean_data_dir", L"-timeout", L"0x7d0", L"-verbose"});
  check(parsed.success(), "name target and options parse");
  check(parsed.arguments.target_kind == vein::cli::TargetKind::Name && parsed.arguments.target_name == L"notepad.exe",
        "name target is captured");
  check(parsed.arguments.options_explicit, "option flags activate explicit option selection");
  check(vein::has_option(parsed.arguments.options, vein::ManualMapOptions::ShiftModuleBase),
        "shift_module_base option is enabled");
  check(!vein::has_option(parsed.arguments.options, vein::ManualMapOptions::CleanDataDir),
        "no-option removes a default ManualMap option");
  check(parsed.arguments.timeout_ms == 2000 && parsed.arguments.verbose, "hex timeout and verbose flag parse");
  check(parsed.arguments.options_explicit && parsed.arguments.options != 0,
        "CLI enables shift without accepting a numeric shift value");
}

void test_invalid_arguments()
{
  check(!parse({L"-path", L"inject.dll"}).success(), "missing target is rejected");
  check(!parse({L"-pid", L"10", L"-name", L"notepad.exe", L"-path", L"inject.dll"}).success(),
        "two target selectors are rejected");
  check(!parse({L"-pid", L"0", L"-path", L"inject.dll"}).success(), "zero PID is rejected");
  check(!parse({L"-pid", L"4294967296", L"-path", L"inject.dll"}).success(), "out-of-range PID is rejected");
  check(!parse({L"-pid", L"12x", L"-path", L"inject.dll"}).success(), "malformed PID is rejected");
  check(!parse({L"-pid", L"10", L"-method", L"unknown", L"-path", L"inject.dll"}).success(),
        "unknown method is rejected");
  check(!parse({L"-pid", L"10", L"-method", L"load_library_exw", L"-path", L"inject.dll"}).success(),
        "removed load_library_exw method is rejected");
  check(!parse({L"-pid", L"10", L"-path", L"inject.dll", L"-option", L"unknown"}).success(),
        "unknown ManualMap option is rejected");
  check(!parse({L"-pid", L"10", L"-path"}).success(), "missing flag value is rejected");
  check(!parse({L"-pid", L"10", L"-path", L"inject.dll", L"-mystery"}).success(), "unknown flag is rejected");
  check(!parse({L"-pid", L"10", L"-path", L"inject.dll", L"-base", L"0x10000000"}).success(),
        "-base is rejected outside unload mode");
  check(!parse({L"-unload", L"-pid", L"10", L"-base", L"0"}).success(), "zero -base is rejected");
  check(!parse({L"-unload", L"-pid", L"10", L"-base", L"12x"}).success(), "malformed -base is rejected");
  check(!parse({L"-unload", L"-pid", L"10"}).success(), "unload requires -path or -base");
  check(!parse({L"-unload", L"-pid", L"10", L"-path", L"inject.dll", L"-base", L"0x10000000"}).success(),
        "unload rejects -path and -base together");
}

void test_help()
{
  const auto parsed = parse({L"-help"});
  check(parsed.success() && parsed.arguments.help, "help does not require target/path");
  const auto long_help = parse({L"--help"});
  check(long_help.success() && long_help.arguments.help, "double-dash help parses");
  const auto help = vein::cli::usage();
  check(help.find("-pid") != std::string_view::npos && help.find("-name") != std::string_view::npos &&
            help.find("-unload") != std::string_view::npos,
        "help documents target selectors and unload mode");
  check(help.find("-base") != std::string_view::npos, "help documents the -base unload selector");
  check(help.find("image_shift") == std::string_view::npos, "help exposes no caller-controlled image shift value");
}

void test_unload_mode()
{
  const auto parsed = parse({L"-unload", L"-pid", L"1234", L"-path", L"C:\\plugins\\inject.dll"});
  check(parsed.success(), "unload mode parses with a PID and module path");
  check(parsed.arguments.unload, "unload flag selects unload mode");

  const auto by_name = parse({L"--unload", L"--name", L"target.exe", L"--path", L"inject.dll", L"--timeout", L"50"});
  check(by_name.success() && by_name.arguments.unload, "double-dash unload mode parses with a name target");

  const auto by_base = parse({L"-unload", L"-pid", L"1234", L"-base", L"0x10000000"});
  check(by_base.success() && by_base.arguments.unload && by_base.arguments.base_explicit &&
            by_base.arguments.base == 0x10000000 && by_base.arguments.target_kind == vein::cli::TargetKind::Pid &&
            by_base.arguments.pid == 1234,
        "unload mode parses with an image base selector");

  check(!parse({L"-unload", L"-pid", L"1234"}).success(), "unload mode still requires a module path or base");
}

void test_full_memory_mode()
{
  const auto parsed = parse({L"-pid", L"1234", L"-method", L"manual_map", L"-path", L"inject.dll", L"-full-memory"});
  check(parsed.success() && parsed.arguments.full_memory, "full-memory ManualMap parses with the ManualMap method");
  check(parse({L"--pid", L"1234", L"--method", L"manual-map", L"--path", L"inject.dll", L"--full_memory"}).success(),
        "double-dash full-memory spelling parses");
  check(!parse({L"-pid", L"1234", L"-path", L"inject.dll", L"-full-memory"}).success(),
        "full-memory rejects the default loader method");
  check(!parse({L"-unload", L"-pid", L"1234", L"-path", L"inject.dll", L"-full-memory"}).success(),
        "full-memory cannot be combined with unload");
  check(vein::cli::usage().find("-full-memory") != std::string_view::npos, "help documents full-memory mode");
}

void test_manual_map_info_codec()
{
  const std::vector<std::uint64_t> slots{0, 0x10010000, 0x20020000};
  const auto encoded = vein::cli::encode_manual_map_info(0x100, slots);
  check(encoded.size() == 0x100, "ManualMapInfo encodes to the cave size");
  const auto decoded = vein::cli::decode_manual_map_info(encoded);
  check(decoded.has_value() && *decoded == slots, "ManualMapInfo list slots round-trip");
  if (decoded)
    check((*decoded)[0] == 0, "ManualMapInfo zero slot marks an empty entry");
  check(vein::cli::encode_manual_map_info(0x20, std::vector<std::uint64_t>{1, 2}).empty(),
        "ManualMapInfo rejects a slot list larger than the cave capacity");
  check(vein::cli::encode_manual_map_info(0x18, std::vector<std::uint64_t>{}).empty(),
        "ManualMapInfo enforces minimum cave size");
  check(vein::cli::encode_manual_map_info(0x24, std::vector<std::uint64_t>{1}).empty(),
        "ManualMapInfo rejects a cave size that is not 8-byte aligned");
  check(vein::cli::encode_manual_map_info(vein::cli::kMaxCaveSize + 8, std::vector<std::uint64_t>{1}).empty(),
        "ManualMapInfo rejects a cave larger than the maximum");

  auto corrupted = encoded;
  corrupted[0x30] ^= 0x5A;
  check(!vein::cli::decode_manual_map_info(corrupted).has_value(), "corrupted ManualMapInfo checksum is rejected");
  corrupted = encoded;
  corrupted[0] ^= 0x5A;
  check(!vein::cli::decode_manual_map_info(corrupted).has_value(), "corrupted ManualMapInfo magic is rejected");
}

void test_meta_data_round_trip()
{
  vein::InjectionResult result{};
  result.image_base_or_module = 0x140000000ull;
  result.remote_alloc_base = 0x10000000;
  result.remote_alloc_size = 0x8000;
  result.module_result = 1;
  result.stage = vein::MapStage::Done;
  result.remote_alloc_kind = vein::RemoteAllocKind::PrivateAllocation;
  result.import_rollback_block = 0x20000000;
  result.loader_tls_owned = true;
  result.loader_tls_rollback_available = true;
  result.loader_tls_entry = 0x10006000;
  result.loader_release_tls = 0x7ff000001234;
  result.loader_release_prologue = 0x1122334455667788ull;
  result.loader_ntdll_base = 0x7ff000000000;
  result.loader_ntdll_size = 0x200000;
  result.loader_release_slot = 0x10006000 + 0x1F0;
  result.remote_loader_aux_base = 0x10006000;
  result.remote_loader_aux_size = 0x1000;
  result.loader_aux_separate = true;
  result.metadata_base = 0x10009000;
  result.metadata_size = 0x1000;

  const auto content = vein::cli::content_hash_bytes(std::span<const std::uint8_t>{});
  check(content.success() && content.value().size == 0, "SHA-256 content hash accepts an empty image");
  if (!content)
    return;
  const auto content_again = vein::cli::content_hash_bytes(std::span<const std::uint8_t>{});
  check(content_again.success() && content_again.value().lo == content.value().lo &&
            content_again.value().hi == content.value().hi,
        "SHA-256 content hash is deterministic");
  const std::array<std::uint8_t, 4> sample{1, 2, 3, 4};
  const auto sample_hash = vein::cli::content_hash_bytes(sample);
  check(sample_hash.success() && sample_hash.value().size == sample.size(), "content hash records raw image size");
  if (sample_hash)
    check(sample_hash.value().lo != content.value().lo || sample_hash.value().hi != content.value().hi,
          "content hash changes with input bytes");

  auto record =
      vein::cli::make_meta_data(result, result.metadata_base, L"C:\\plugins\\inject.dll",
                                vein::cli::MetaIdentityKind::PathAndContent, content.value(), 1234, vein::Arch::X64);
  const auto bytes = vein::cli::encode_meta_data(record);
  const auto decoded = vein::cli::decode_meta_data(bytes);
  check(decoded.has_value(), "MetaData record round-trips");
  if (!decoded)
    return;
  check(decoded->pid == 1234 && decoded->arch == static_cast<std::uint32_t>(vein::Arch::X64),
        "MetaData preserves PID and arch");
  check(decoded->metadata_self == result.metadata_base, "MetaData stores its own remote address");
  check(decoded->content_hash_lo == content.value().lo && decoded->content_hash_hi == content.value().hi &&
            decoded->content_size == content.value().size,
        "MetaData preserves content identity");
  check(vein::cli::path_identity(L"C:\\plugins\\inject.dll") == vein::cli::path_identity(L"c:\\PLUGINS\\INJECT.DLL"),
        "metadata path identity is case-insensitive");
  check(vein::cli::meta_data_matches_path(*decoded, L"c:\\plugins\\INJECT.dll", std::nullopt),
        "PathAndContent metadata matches its recorded path case-insensitively");
  check(vein::cli::meta_data_matches_path(*decoded, L"D:\\moved\\copy.dll", content.value()),
        "PathAndContent metadata matches identical file content at another path");
  check(!vein::cli::meta_data_matches_path(*decoded, L"D:\\moved\\copy.dll", std::nullopt),
        "PathAndContent metadata rejects a different path without matching content");

  auto restored = vein::cli::injection_result_from_meta_data(*decoded);
  check(restored.success(), "MetaData reconstructs an InjectionResult");
  if (restored)
  {
    const auto& value = restored.value();
    check(value.image_base_or_module == result.image_base_or_module &&
              value.remote_alloc_base == result.remote_alloc_base &&
              value.remote_alloc_size == result.remote_alloc_size &&
              value.import_rollback_block == result.import_rollback_block &&
              value.loader_tls_owned == result.loader_tls_owned &&
              value.loader_tls_rollback_available == result.loader_tls_rollback_available &&
              value.loader_tls_entry == result.loader_tls_entry &&
              value.loader_release_tls == result.loader_release_tls &&
              value.loader_release_prologue == result.loader_release_prologue &&
              value.loader_ntdll_base == result.loader_ntdll_base &&
              value.loader_ntdll_size == result.loader_ntdll_size &&
              value.loader_release_slot == result.loader_release_slot &&
              value.remote_loader_aux_base == result.remote_loader_aux_base &&
              value.remote_loader_aux_size == result.remote_loader_aux_size &&
              value.loader_aux_separate == result.loader_aux_separate && value.metadata_base == result.metadata_base &&
              value.metadata_size == result.metadata_size,
          "MetaData preserves every release_image and metadata field");
  }

  auto corrupted = bytes;
  corrupted[0x30] ^= 0x5A;
  check(!vein::cli::decode_meta_data(corrupted).has_value(), "corrupted MetaData checksum is rejected");

  record.flags |= 1u << 31;
  const auto bad_flags = vein::cli::injection_result_from_meta_data(record);
  check(!bad_flags.success(), "MetaData with unknown flag bits is rejected");
}

auto make_test_pe_header() -> std::vector<std::uint8_t>
{
  std::vector<std::uint8_t> header(0x1000, 0);
  auto write_u16 = [&](std::size_t off, std::uint16_t value) {
    header[off] = static_cast<std::uint8_t>(value & 0xFFu);
    header[off + 1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
  };
  auto write_u32 = [&](std::size_t off, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i)
      header[off + i] = static_cast<std::uint8_t>((value >> (i * 8)) & 0xFFu);
  };
  header[0] = 'M';
  header[1] = 'Z';
  write_u32(0x3C, 0x80);
  header[0x80] = 'P';
  header[0x81] = 'E';
  write_u16(0x80 + 6, 3);      // NumberOfSections
  write_u16(0x80 + 20, 0xF0);  // SizeOfOptionalHeader (PE32+)
  const std::size_t optional = 0x80 + 24;
  write_u16(optional, 0x20B);        // PE32+
  write_u32(optional + 32, 0x1000);  // SectionAlignment
  write_u32(optional + 56, 0x5000);  // SizeOfImage
  write_u32(optional + 60, 0x1000);  // SizeOfHeaders
  const std::size_t table = optional + 0xF0;
  auto section = [&](std::size_t index, std::uint32_t virtual_size, std::uint32_t rva, std::uint32_t raw_size,
                     std::uint32_t characteristics) {
    const std::size_t off = table + index * 40;
    write_u32(off + 8, virtual_size);
    write_u32(off + 12, rva);
    write_u32(off + 16, raw_size);
    write_u32(off + 36, characteristics);
  };
  section(0, 0x600, 0x1000, 0x600, 0x60000020u);  // .text RX
  section(1, 0x700, 0x2000, 0x700, 0xC0000040u);  // .data RW
  section(2, 0x300, 0x4000, 0x300, 0x42000040u);  // discardable
  return header;
}

void test_cave_candidate_planning()
{
  const auto header = make_test_pe_header();
  const auto candidates = vein::cli::parse_cave_candidates(header);
  check(candidates.success(), "valid PE header yields cave candidates");
  if (!candidates)
    return;
  const auto& list = candidates.value();
  check(list.size() == 3, "cave planner returns writable, read-only, and header candidates");
  if (list.size() == 3)
  {
    check(list[0].kind == vein::cli::CaveKind::SectionWritable && list[0].rva == 0x2700 && list[0].size == 0x900,
          "writable section tail is the first fallback candidate");
    check(list[1].kind == vein::cli::CaveKind::SectionOther && list[1].rva == 0x1600 && list[1].size == 0xA00,
          "other non-discardable section tail is the second candidate");
    check(list[2].kind == vein::cli::CaveKind::Header && list[2].rva == 0x200 && list[2].rva + list[2].size <= 0x1000,
          "PE header slack is the final candidate and stays below the first section");
  }

  auto discard_only = make_test_pe_header();
  auto truncated = std::span<const std::uint8_t>(discard_only.data(), 0x100);
  check(!vein::cli::parse_cave_candidates(truncated).success(), "truncated PE header is rejected");
  discard_only[0] = 'X';
  check(!vein::cli::parse_cave_candidates(discard_only).success(), "invalid MZ signature is rejected");
}

}  // namespace

auto main() -> int
{
  test_pid_manual_map();
  test_name_and_explicit_options();
  test_invalid_arguments();
  test_help();
  test_unload_mode();
  test_full_memory_mode();
  test_manual_map_info_codec();
  test_meta_data_round_trip();
  test_cave_candidate_planning();
  if (g_failures == 0)
  {
    std::println("cli_arguments_test: OK");
    return 0;
  }
  std::println("cli_arguments_test: FAILED ({})", g_failures);
  return 1;
}
