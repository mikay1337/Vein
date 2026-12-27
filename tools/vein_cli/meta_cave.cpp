#include <Windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <limits>
#include <optional>
#include <string>
#include <vector>

#include "meta_cave.hpp"
#include "vein/process/memory.hpp"

namespace vein::cli
{

namespace
{

constexpr std::size_t kOffInfoMagic = 0x00;
constexpr std::size_t kOffInfoChecksum = 0x08;
constexpr std::size_t kOffInfoVersion = 0x10;
constexpr std::size_t kOffInfoReserved = 0x14;
constexpr std::size_t kOffInfoSlots = 0x18;

constexpr std::size_t kOffMetaMagic = 0x00;
constexpr std::size_t kOffMetaChecksum = 0x08;
constexpr std::size_t kOffMetaSelf = 0x10;
constexpr std::size_t kOffMetaImageBase = 0x18;
constexpr std::size_t kOffMetaAllocBase = 0x20;
constexpr std::size_t kOffMetaAllocSize = 0x28;
constexpr std::size_t kOffMetaImportBlock = 0x30;
constexpr std::size_t kOffMetaTlsEntry = 0x38;
constexpr std::size_t kOffMetaReleaseTls = 0x40;
constexpr std::size_t kOffMetaReleasePrologue = 0x48;
constexpr std::size_t kOffMetaNtdllBase = 0x50;
constexpr std::size_t kOffMetaNtdllSize = 0x58;
constexpr std::size_t kOffMetaReleaseSlot = 0x60;
constexpr std::size_t kOffMetaAuxBase = 0x68;
constexpr std::size_t kOffMetaAuxSize = 0x70;
constexpr std::size_t kOffMetaPathHash = 0x78;
constexpr std::size_t kOffMetaContentLo = 0x80;
constexpr std::size_t kOffMetaContentHi = 0x88;
constexpr std::size_t kOffMetaContentSize = 0x90;
constexpr std::size_t kOffMetaModuleResult = 0x98;
constexpr std::size_t kOffMetaPid = 0xA0;
constexpr std::size_t kOffMetaArch = 0xA4;
constexpr std::size_t kOffMetaVersion = 0xA8;
constexpr std::size_t kOffMetaFlags = 0xAC;
constexpr std::size_t kOffMetaAllocKind = 0xB0;
constexpr std::size_t kOffMetaStage = 0xB4;
constexpr std::size_t kOffMetaIdentity = 0xB8;
constexpr std::size_t kOffMetaPathLength = 0xBC;
constexpr std::size_t kOffMetaPath = 0xC0;

static_assert(kOffInfoSlots == kManualMapInfoHeaderSize, "ManualMapInfo layout");
static_assert(kOffMetaPath + kMetaDataPathCapacity * sizeof(wchar_t) <= kMetaDataPageSize,
              "MetaData path must fit one page");
static_assert(sizeof(wchar_t) == 2, "MetaData path uses UTF-16 wchar_t");

constexpr std::uint64_t kFnvOffset = 0xcbf29ce484222325ull;
constexpr std::uint64_t kFnvPrime = 0x100000001b3ull;

auto write_u16(std::span<std::uint8_t> buffer, std::size_t offset, std::uint16_t value) -> void
{
  buffer[offset] = static_cast<std::uint8_t>(value & 0xFFu);
  buffer[offset + 1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
}

auto write_u32(std::span<std::uint8_t> buffer, std::size_t offset, std::uint32_t value) -> void
{
  for (std::size_t i = 0; i < 4; ++i)
    buffer[offset + i] = static_cast<std::uint8_t>((value >> (i * 8)) & 0xFFu);
}

auto write_u64(std::span<std::uint8_t> buffer, std::size_t offset, std::uint64_t value) -> void
{
  for (std::size_t i = 0; i < 8; ++i)
    buffer[offset + i] = static_cast<std::uint8_t>((value >> (i * 8)) & 0xFFu);
}

auto read_u16(std::span<const std::uint8_t> buffer, std::size_t offset) -> std::uint16_t
{
  return static_cast<std::uint16_t>(static_cast<std::uint16_t>(buffer[offset]) |
                                    (static_cast<std::uint16_t>(buffer[offset + 1]) << 8));
}

auto read_u32(std::span<const std::uint8_t> buffer, std::size_t offset) -> std::uint32_t
{
  std::uint32_t value = 0;
  for (std::size_t i = 0; i < 4; ++i)
    value |= static_cast<std::uint32_t>(buffer[offset + i]) << (i * 8);
  return value;
}

auto read_u64(std::span<const std::uint8_t> buffer, std::size_t offset) -> std::uint64_t
{
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 8; ++i)
    value |= static_cast<std::uint64_t>(buffer[offset + i]) << (i * 8);
  return value;
}

auto fnv1a(std::span<const std::uint8_t> bytes) -> std::uint64_t
{
  std::uint64_t hash = kFnvOffset;
  for (const auto byte : bytes)
  {
    hash ^= byte;
    hash *= kFnvPrime;
  }
  return hash;
}

auto fits_uintptr(std::uint64_t value) noexcept -> bool
{
  return value <= std::numeric_limits<std::uintptr_t>::max();
}

auto fits_size(std::uint64_t value) noexcept -> bool
{
  return value <= std::numeric_limits<std::size_t>::max();
}

auto is_power_of_two(std::uint64_t value) noexcept -> bool
{
  return value != 0 && (value & (value - 1)) == 0;
}

auto align_down(std::uint64_t value, std::uint64_t alignment) noexcept -> std::uint64_t
{
  return value & ~(alignment - 1);
}

auto align_up(std::uint64_t value, std::uint64_t alignment) -> std::optional<std::uint64_t>
{
  if (!is_power_of_two(alignment))
    return std::nullopt;
  if (value > std::numeric_limits<std::uint64_t>::max() - (alignment - 1))
    return std::nullopt;
  return (value + alignment - 1) & ~(alignment - 1);
}

auto all_zero(std::span<const std::uint8_t> bytes) noexcept -> bool
{
  return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t value) {
    return value == 0;
  });
}

auto nt_success(NTSTATUS status) noexcept -> bool
{
  return status >= 0;
}

struct Sha256State
{
  BCRYPT_ALG_HANDLE algorithm{nullptr};
  BCRYPT_HASH_HANDLE hash{nullptr};
  std::vector<std::uint8_t> object{};
  std::array<std::uint8_t, 32> digest{};

  ~Sha256State()
  {
    if (hash != nullptr)
      (void)::BCryptDestroyHash(hash);
    if (algorithm != nullptr)
      (void)::BCryptCloseAlgorithmProvider(algorithm, 0);
  }

  auto init() -> bool
  {
    if (!nt_success(::BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
      return false;
    ULONG object_length = 0;
    ULONG result_length = 0;
    if (!nt_success(::BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_length),
                                        sizeof(object_length), &result_length, 0)))
      return false;
    object.resize(object_length);
    return nt_success(
        ::BCryptCreateHash(algorithm, &hash, object.data(), static_cast<ULONG>(object.size()), nullptr, 0, 0));
  }

  auto update(std::span<const std::uint8_t> bytes) -> bool
  {
    std::size_t offset = 0;
    while (offset < bytes.size())
    {
      const std::size_t chunk = std::min<std::size_t>(bytes.size() - offset, 0x7FFFFFFFu);
      if (!nt_success(::BCryptHashData(hash, const_cast<PUCHAR>(bytes.data() + offset), static_cast<ULONG>(chunk), 0)))
        return false;
      offset += chunk;
    }
    return true;
  }

  auto finish() -> bool
  {
    return nt_success(::BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0));
  }
};

auto write_protected(const RemoteMemory& memory, std::uintptr_t address, std::span<const std::uint8_t> bytes)
    -> Result<void>
{
  if (bytes.empty())
    return Result<void>::ok();
  auto old_protect = memory.protect(address, bytes.size(), PAGE_READWRITE);
  if (!old_protect)
    return Result<void>::err(old_protect.error());
  auto written = memory.write(address, bytes.data(), bytes.size());
  auto restored = memory.protect(address, bytes.size(), old_protect.value());
  if (!written)
    return written;
  if (!restored)
    return Result<void>::err(restored.error());
  return Result<void>::ok();
}

auto read_cave(const RemoteMemory& memory, std::uintptr_t main_module_base, const CaveCandidate& candidate,
               std::vector<std::uint8_t>& bytes) -> Result<void>
{
  bytes.resize(candidate.size);
  return memory.read(main_module_base + candidate.rva, bytes.data(), bytes.size());
}

auto cave_magic_matches(std::span<const std::uint8_t> bytes, std::uint64_t magic) noexcept -> bool
{
  return bytes.size() >= 8 && read_u64(bytes, 0) == magic;
}

auto header_required_bytes(std::span<const std::uint8_t> header, std::uint32_t& required) -> Result<void>
{
  if (header.size() < 0x40 || read_u16(header, 0) != 0x5A4D)
    return Result<void>::err(ErrorCode::InvalidImage, "target image does not start with MZ");
  const auto pe_offset = read_u32(header, 0x3C);
  if (pe_offset > header.size() || header.size() - pe_offset < 24)
    return Result<void>::err(ErrorCode::InvalidImage, "target e_lfanew is outside the PE header");
  if (read_u32(header, pe_offset) != 0x00004550)
    return Result<void>::err(ErrorCode::InvalidImage, "target PE signature is invalid");
  const auto section_count = read_u16(header, pe_offset + 6);
  const auto optional_size = read_u16(header, pe_offset + 20);
  if (optional_size < 64)
    return Result<void>::err(ErrorCode::InvalidImage, "target optional header is too small");
  const std::uint64_t section_table = static_cast<std::uint64_t>(pe_offset) + 24 + optional_size;
  const std::uint64_t table_bytes = static_cast<std::uint64_t>(section_count) * 40;
  if (section_table > 0x10000 || table_bytes > 0x10000 || section_table + table_bytes > 0x20000)
    return Result<void>::err(ErrorCode::InvalidImage, "target section table is unreasonably large");
  required = static_cast<std::uint32_t>(section_table + table_bytes);
  return Result<void>::ok();
}

}  // namespace

auto path_identity(std::wstring_view path) -> std::uint64_t
{
  std::wstring upper(path.size(), L'\0');
  if (!path.empty())
  {
    const auto* data = path.data();
    const auto limit = std::min<std::size_t>(path.size(), static_cast<std::size_t>(std::numeric_limits<int>::max()));
    const int mapped = ::LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, data, static_cast<int>(limit),
                                       upper.data(), static_cast<int>(limit), nullptr, nullptr, 0);
    if (mapped <= 0 || static_cast<std::size_t>(mapped) > upper.size())
    {
      for (std::size_t i = 0; i < path.size(); ++i)
        upper[i] = static_cast<wchar_t>(std::towupper(static_cast<wint_t>(path[i])));
    }
    else
    {
      upper.resize(static_cast<std::size_t>(mapped));
    }
  }

  std::uint64_t hash = kFnvOffset;
  for (const wchar_t ch : upper)
  {
    const auto value = static_cast<std::uint16_t>(ch);
    hash ^= static_cast<std::uint8_t>(value & 0xFFu);
    hash *= kFnvPrime;
    hash ^= static_cast<std::uint8_t>((value >> 8) & 0xFFu);
    hash *= kFnvPrime;
  }
  return hash;
}

auto content_hash_bytes(std::span<const std::uint8_t> bytes) -> vein::Result<ContentHash>
{
  Sha256State state{};
  if (!state.init())
    return vein::Result<ContentHash>::err(ErrorCode::InternalError, "Could not initialize SHA-256");
  if (!state.update(bytes) || !state.finish())
    return vein::Result<ContentHash>::err(ErrorCode::InternalError, "SHA-256 hashing failed");
  ContentHash out{};
  out.lo = read_u64(state.digest, 0);
  out.hi = read_u64(state.digest, 8);
  out.size = static_cast<std::uint64_t>(bytes.size());
  return vein::Result<ContentHash>::ok(out);
}

auto content_hash_file(const std::filesystem::path& path) -> vein::Result<ContentHash>
{
  std::error_code ec;
  if (!std::filesystem::exists(path, ec))
    return vein::Result<ContentHash>::err(ErrorCode::FileNotFound, "file not found: " + path.string());
  std::ifstream file(path, std::ios::binary);
  if (!file)
    return vein::Result<ContentHash>::err(ErrorCode::InvalidArgument, "cannot open file: " + path.string());

  Sha256State state{};
  if (!state.init())
    return vein::Result<ContentHash>::err(ErrorCode::InternalError, "Could not initialize SHA-256");
  std::array<char, 0x10000> buffer{};
  std::uint64_t total = 0;
  while (file)
  {
    file.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const auto got = file.gcount();
    if (got <= 0)
      break;
    const auto chunk = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(buffer.data()),
                                                     static_cast<std::size_t>(got));
    if (!state.update(chunk))
      return vein::Result<ContentHash>::err(ErrorCode::InternalError, "SHA-256 hashing failed");
    total += static_cast<std::uint64_t>(got);
  }
  if (file.bad())
    return vein::Result<ContentHash>::err(ErrorCode::InvalidImage, "read error while hashing file");
  if (!state.finish())
    return vein::Result<ContentHash>::err(ErrorCode::InternalError, "SHA-256 finalization failed");
  ContentHash out{};
  out.lo = read_u64(state.digest, 0);
  out.hi = read_u64(state.digest, 8);
  out.size = total;
  return vein::Result<ContentHash>::ok(out);
}

auto parse_cave_candidates(std::span<const std::uint8_t> header) -> vein::Result<std::vector<CaveCandidate>>
{
  std::uint32_t required = 0;
  if (auto check = header_required_bytes(header, required); !check)
    return vein::Result<std::vector<CaveCandidate>>::err(check.error());
  if (header.size() < required)
    return vein::Result<std::vector<CaveCandidate>>::err(ErrorCode::InvalidImage, "target PE header is truncated");

  const auto pe_offset = read_u32(header, 0x3C);
  const auto section_count = read_u16(header, pe_offset + 6);
  const auto optional_size = read_u16(header, pe_offset + 20);
  const std::size_t optional = static_cast<std::size_t>(pe_offset) + 24;
  const auto magic = read_u16(header, optional);
  if (magic != 0x10B && magic != 0x20B)
    return vein::Result<std::vector<CaveCandidate>>::err(ErrorCode::InvalidImage,
                                                         "target optional header magic is invalid");

  const auto section_alignment = static_cast<std::uint64_t>(read_u32(header, optional + 32));
  const auto size_of_image = static_cast<std::uint64_t>(read_u32(header, optional + 56));
  const auto size_of_headers = static_cast<std::uint64_t>(read_u32(header, optional + 60));
  if (!is_power_of_two(section_alignment) || section_alignment < 0x1000)
    return vein::Result<std::vector<CaveCandidate>>::err(ErrorCode::InvalidImage, "target SectionAlignment is invalid");
  if (size_of_image == 0 || size_of_headers == 0)
    return vein::Result<std::vector<CaveCandidate>>::err(ErrorCode::InvalidImage, "target image sizes are invalid");

  const std::size_t section_table = optional + optional_size;
  const std::size_t section_table_end = section_table + static_cast<std::size_t>(section_count) * 40;

  struct RawSection
  {
    std::uint32_t rva{0};
    std::uint32_t mapped_span{0};
    bool discardable{false};
    bool writable{false};
  };
  std::vector<RawSection> sections;
  std::uint64_t first_section_rva = 0;
  for (std::size_t i = 0; i < section_count; ++i)
  {
    const std::size_t off = section_table + i * 40;
    const auto virtual_size = static_cast<std::uint64_t>(read_u32(header, off + 8));
    const auto virtual_address = static_cast<std::uint64_t>(read_u32(header, off + 12));
    const auto raw_size = static_cast<std::uint64_t>(read_u32(header, off + 16));
    const auto characteristics = read_u32(header, off + 36);
    if (first_section_rva == 0 || virtual_address < first_section_rva)
      first_section_rva = virtual_address;
    RawSection section{};
    section.rva = static_cast<std::uint32_t>(virtual_address);
    const auto mapped_span = std::max(virtual_size, raw_size);
    section.mapped_span =
        static_cast<std::uint32_t>(std::min<std::uint64_t>(mapped_span, std::numeric_limits<std::uint32_t>::max()));
    section.discardable = (characteristics & 0x02000000u) != 0;  // IMAGE_SCN_MEM_DISCARDABLE
    section.writable = (characteristics & 0x80000000u) != 0;     // IMAGE_SCN_MEM_WRITE
    sections.push_back(section);
  }

  std::sort(sections.begin(), sections.end(), [](const RawSection& left, const RawSection& right) {
    return left.rva < right.rva;
  });

  struct SectionRange
  {
    std::uint32_t rva{0};
    std::uint32_t size{0};
    bool writable{false};
  };
  std::vector<SectionRange> writable_sections;
  std::vector<SectionRange> other_sections;
  for (std::size_t i = 0; i < sections.size(); ++i)
  {
    const auto& section = sections[i];
    if (section.discardable || section.mapped_span == 0)
      continue;
    const std::uint64_t next_rva =
        i + 1 < sections.size() ? static_cast<std::uint64_t>(sections[i + 1].rva) : size_of_image;
    auto extent = align_up(section.mapped_span, section_alignment);
    auto content_end = align_up(section.mapped_span, 16);
    if (!extent || !content_end)
      return vein::Result<std::vector<CaveCandidate>>::err(ErrorCode::InvalidImage, "target section range overflows");
    const auto start = align_up(static_cast<std::uint64_t>(section.rva) + *content_end, 16);
    const std::uint64_t extent_end = static_cast<std::uint64_t>(section.rva) + *extent;
    const std::uint64_t end = std::min({extent_end, next_rva, size_of_image});
    if (!start || *start >= end)
      continue;
    const std::uint64_t available = (end - *start) & ~0xFu;
    const std::uint64_t size = std::min<std::uint64_t>(available, kMaxCaveSize);
    if (size < kMinCaveSize)
      continue;
    SectionRange range{};
    range.rva = static_cast<std::uint32_t>(*start);
    range.size = static_cast<std::uint32_t>(size);
    range.writable = section.writable;
    if (range.writable)
      writable_sections.push_back(range);
    else
      other_sections.push_back(range);
  }

  std::vector<CaveCandidate> candidates;
  for (const auto& range : writable_sections)
    candidates.push_back(CaveCandidate{range.rva, range.size, CaveKind::SectionWritable});
  for (const auto& range : other_sections)
    candidates.push_back(CaveCandidate{range.rva, range.size, CaveKind::SectionOther});

  const std::uint64_t header_page = std::max<std::uint64_t>(size_of_headers, 0x1000);
  const std::uint64_t header_limit =
      std::min<std::uint64_t>(header_page, first_section_rva == 0 ? 0x1000ull : first_section_rva);
  const std::uint64_t header_start = align_up(section_table_end, 16).value_or(0);
  if (header_limit > header_start)
  {
    const std::uint64_t available = (header_limit - header_start) & ~0xFu;
    const std::uint64_t size = std::min<std::uint64_t>(available, kMaxCaveSize);
    if (size >= kMinCaveSize && header_start <= std::numeric_limits<std::uint32_t>::max())
    {
      candidates.push_back(
          CaveCandidate{static_cast<std::uint32_t>(header_start), static_cast<std::uint32_t>(size), CaveKind::Header});
    }
  }
  return vein::Result<std::vector<CaveCandidate>>::ok(std::move(candidates));
}

auto encode_manual_map_info(std::size_t cave_size, std::span<const std::uint64_t> slots) -> std::vector<std::uint8_t>
{
  if (cave_size > kMaxCaveSize || (cave_size % 8) != 0)
    return {};
  const std::size_t size = cave_size;
  if (size < kMinCaveSize)
    return {};
  // The slot list is explicit: its length is the number of slots up to and
  // including the last non-zero entry. Trailing zero capacity is omitted so
  // decoded lists match the encoded list and freed slots do not grow forever.
  std::size_t slot_count = slots.size();
  while (slot_count > 0 && slots[slot_count - 1] == 0)
    --slot_count;
  const std::size_t capacity = (size - kOffInfoSlots) / sizeof(std::uint64_t);
  if (slot_count > capacity)
    return {};
  std::vector<std::uint8_t> buffer(size, 0);
  write_u64(buffer, kOffInfoMagic, kManualMapInfoMagic);
  write_u64(buffer, kOffInfoChecksum, 0);
  write_u32(buffer, kOffInfoVersion, kManualMapInfoVersion);
  write_u32(buffer, kOffInfoReserved, 0);
  for (std::size_t i = 0; i < slot_count; ++i)
    write_u64(buffer, kOffInfoSlots + i * sizeof(std::uint64_t), slots[i]);
  write_u64(buffer, kOffInfoChecksum, fnv1a(buffer));
  return buffer;
}

auto decode_manual_map_info(std::span<const std::uint8_t> cave_bytes) -> std::optional<std::vector<std::uint64_t>>
{
  if (cave_bytes.size() < kMinCaveSize || (cave_bytes.size() % 8) != 0)
    return std::nullopt;
  if (read_u64(cave_bytes, kOffInfoMagic) != kManualMapInfoMagic ||
      read_u32(cave_bytes, kOffInfoVersion) != kManualMapInfoVersion || read_u32(cave_bytes, kOffInfoReserved) != 0)
    return std::nullopt;
  const std::uint64_t stored_checksum = read_u64(cave_bytes, kOffInfoChecksum);
  std::vector<std::uint8_t> checksum_bytes(cave_bytes.begin(), cave_bytes.end());
  write_u64(checksum_bytes, kOffInfoChecksum, 0);
  if (fnv1a(checksum_bytes) != stored_checksum)
    return std::nullopt;
  const std::size_t capacity = (cave_bytes.size() - kOffInfoSlots) / sizeof(std::uint64_t);
  std::size_t slot_count = capacity;
  while (slot_count > 0 && read_u64(cave_bytes, kOffInfoSlots + (slot_count - 1) * sizeof(std::uint64_t)) == 0)
    --slot_count;
  std::vector<std::uint64_t> slots(slot_count, 0);
  for (std::size_t i = 0; i < slot_count; ++i)
    slots[i] = read_u64(cave_bytes, kOffInfoSlots + i * sizeof(std::uint64_t));
  return slots;
}

auto meta_data_flags_from_result(const vein::InjectionResult& result) -> std::uint32_t
{
  std::uint32_t flags = 0;
  if (result.loader_tls_owned)
    flags |= kMetaDataFlagLoaderTlsOwned;
  if (result.loader_aux_separate)
    flags |= kMetaDataFlagLoaderAuxSeparate;
  if (result.import_block_freed)
    flags |= kMetaDataFlagImportBlockFreed;
  if (result.loader_tls_unlinked)
    flags |= kMetaDataFlagLoaderTlsUnlinked;
  if (result.loader_aux_freed)
    flags |= kMetaDataFlagLoaderAuxFreed;
  if (result.released)
    flags |= kMetaDataFlagReleased;
  if (result.loader_tls_rollback_available)
    flags |= kMetaDataFlagLoaderTlsRollbackAvailable;
  return flags;
}

auto make_meta_data(const vein::InjectionResult& result, std::uintptr_t metadata_self, std::wstring_view path,
                    MetaIdentityKind identity, const ContentHash& content, std::uint32_t pid, vein::Arch arch)
    -> MetaData
{
  MetaData record{};
  record.pid = pid;
  record.arch = static_cast<std::uint32_t>(arch);
  record.version = kMetaDataVersion;
  record.metadata_self = static_cast<std::uint64_t>(metadata_self);
  record.image_base = result.image_base_or_module;
  record.remote_alloc_base = static_cast<std::uint64_t>(result.remote_alloc_base);
  record.remote_alloc_size = static_cast<std::uint64_t>(result.remote_alloc_size);
  record.import_rollback_block = static_cast<std::uint64_t>(result.import_rollback_block);
  record.loader_tls_entry = static_cast<std::uint64_t>(result.loader_tls_entry);
  record.loader_release_tls = static_cast<std::uint64_t>(result.loader_release_tls);
  record.loader_release_prologue = result.loader_release_prologue;
  record.loader_ntdll_base = static_cast<std::uint64_t>(result.loader_ntdll_base);
  record.loader_ntdll_size = result.loader_ntdll_size;
  record.loader_release_slot = static_cast<std::uint64_t>(result.loader_release_slot);
  record.remote_loader_aux_base = static_cast<std::uint64_t>(result.remote_loader_aux_base);
  record.remote_loader_aux_size = static_cast<std::uint64_t>(result.remote_loader_aux_size);
  record.module_result_bits = static_cast<std::uint64_t>(result.module_result);
  record.remote_alloc_kind = static_cast<std::uint32_t>(result.remote_alloc_kind);
  record.stage = static_cast<std::uint32_t>(result.stage);
  record.flags = meta_data_flags_from_result(result);
  record.identity_kind = static_cast<std::uint32_t>(identity);
  record.content_hash_lo = content.lo;
  record.content_hash_hi = content.hi;
  record.content_size = content.size;
  if (identity == MetaIdentityKind::Path || identity == MetaIdentityKind::PathAndContent)
  {
    record.path_hash = path_identity(path);
    record.path_length =
        static_cast<std::uint32_t>(std::min<std::size_t>(path.size(), std::numeric_limits<std::uint32_t>::max()));
    const std::size_t copied = std::min<std::size_t>(path.size(), kMetaDataPathCapacity);
    for (std::size_t i = 0; i < copied; ++i)
      record.path[i] = path[i];
    if (copied < kMetaDataPathCapacity)
      record.path[copied] = L'\0';
  }
  return record;
}

auto encode_meta_data(const MetaData& record) -> std::array<std::uint8_t, kMetaDataPageSize>
{
  std::array<std::uint8_t, kMetaDataPageSize> buffer{};
  write_u64(buffer, kOffMetaMagic, kMetaDataMagic);
  write_u64(buffer, kOffMetaChecksum, 0);
  write_u64(buffer, kOffMetaSelf, record.metadata_self);
  write_u64(buffer, kOffMetaImageBase, record.image_base);
  write_u64(buffer, kOffMetaAllocBase, record.remote_alloc_base);
  write_u64(buffer, kOffMetaAllocSize, record.remote_alloc_size);
  write_u64(buffer, kOffMetaImportBlock, record.import_rollback_block);
  write_u64(buffer, kOffMetaTlsEntry, record.loader_tls_entry);
  write_u64(buffer, kOffMetaReleaseTls, record.loader_release_tls);
  write_u64(buffer, kOffMetaReleasePrologue, record.loader_release_prologue);
  write_u64(buffer, kOffMetaNtdllBase, record.loader_ntdll_base);
  write_u64(buffer, kOffMetaNtdllSize, record.loader_ntdll_size);
  write_u64(buffer, kOffMetaReleaseSlot, record.loader_release_slot);
  write_u64(buffer, kOffMetaAuxBase, record.remote_loader_aux_base);
  write_u64(buffer, kOffMetaAuxSize, record.remote_loader_aux_size);
  write_u64(buffer, kOffMetaPathHash, record.path_hash);
  write_u64(buffer, kOffMetaContentLo, record.content_hash_lo);
  write_u64(buffer, kOffMetaContentHi, record.content_hash_hi);
  write_u64(buffer, kOffMetaContentSize, record.content_size);
  write_u64(buffer, kOffMetaModuleResult, record.module_result_bits);
  write_u32(buffer, kOffMetaPid, record.pid);
  write_u32(buffer, kOffMetaArch, record.arch);
  write_u32(buffer, kOffMetaVersion, record.version);
  write_u32(buffer, kOffMetaFlags, record.flags);
  write_u32(buffer, kOffMetaAllocKind, record.remote_alloc_kind);
  write_u32(buffer, kOffMetaStage, record.stage);
  write_u32(buffer, kOffMetaIdentity, record.identity_kind);
  write_u32(buffer, kOffMetaPathLength, record.path_length);
  for (std::size_t i = 0; i < kMetaDataPathCapacity; ++i)
    write_u16(buffer, kOffMetaPath + i * 2, static_cast<std::uint16_t>(record.path[i]));
  write_u64(buffer, kOffMetaChecksum, fnv1a(buffer));
  return buffer;
}

auto decode_meta_data(std::span<const std::uint8_t> bytes) -> std::optional<MetaData>
{
  if (bytes.size() < kMetaDataPageSize)
    return std::nullopt;
  const auto page = bytes.first(kMetaDataPageSize);
  if (read_u64(page, kOffMetaMagic) != kMetaDataMagic || read_u32(page, kOffMetaVersion) != kMetaDataVersion)
    return std::nullopt;
  const std::uint64_t stored_checksum = read_u64(page, kOffMetaChecksum);
  std::array<std::uint8_t, kMetaDataPageSize> checksum_bytes{};
  std::memcpy(checksum_bytes.data(), page.data(), kMetaDataPageSize);
  write_u64(checksum_bytes, kOffMetaChecksum, 0);
  if (fnv1a(checksum_bytes) != stored_checksum)
    return std::nullopt;

  MetaData record{};
  record.magic = kMetaDataMagic;
  record.checksum = stored_checksum;
  record.metadata_self = read_u64(page, kOffMetaSelf);
  record.image_base = read_u64(page, kOffMetaImageBase);
  record.remote_alloc_base = read_u64(page, kOffMetaAllocBase);
  record.remote_alloc_size = read_u64(page, kOffMetaAllocSize);
  record.import_rollback_block = read_u64(page, kOffMetaImportBlock);
  record.loader_tls_entry = read_u64(page, kOffMetaTlsEntry);
  record.loader_release_tls = read_u64(page, kOffMetaReleaseTls);
  record.loader_release_prologue = read_u64(page, kOffMetaReleasePrologue);
  record.loader_ntdll_base = read_u64(page, kOffMetaNtdllBase);
  record.loader_ntdll_size = read_u64(page, kOffMetaNtdllSize);
  record.loader_release_slot = read_u64(page, kOffMetaReleaseSlot);
  record.remote_loader_aux_base = read_u64(page, kOffMetaAuxBase);
  record.remote_loader_aux_size = read_u64(page, kOffMetaAuxSize);
  record.path_hash = read_u64(page, kOffMetaPathHash);
  record.content_hash_lo = read_u64(page, kOffMetaContentLo);
  record.content_hash_hi = read_u64(page, kOffMetaContentHi);
  record.content_size = read_u64(page, kOffMetaContentSize);
  record.module_result_bits = read_u64(page, kOffMetaModuleResult);
  record.pid = read_u32(page, kOffMetaPid);
  record.arch = read_u32(page, kOffMetaArch);
  record.version = read_u32(page, kOffMetaVersion);
  record.flags = read_u32(page, kOffMetaFlags);
  record.remote_alloc_kind = read_u32(page, kOffMetaAllocKind);
  record.stage = read_u32(page, kOffMetaStage);
  record.identity_kind = read_u32(page, kOffMetaIdentity);
  record.path_length = read_u32(page, kOffMetaPathLength);
  for (std::size_t i = 0; i < kMetaDataPathCapacity; ++i)
    record.path[i] = static_cast<wchar_t>(read_u16(page, kOffMetaPath + i * 2));
  return record;
}

auto injection_result_from_meta_data(const MetaData& record) -> Result<InjectionResult>
{
  if ((record.flags & ~kMetaDataKnownFlags) != 0)
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument, "ManualMap metadata has unknown flag bits");
  if (record.remote_alloc_kind > static_cast<std::uint32_t>(RemoteAllocKind::SectionView))
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument, "ManualMap metadata has invalid allocation kind");
  if (record.remote_alloc_base == 0 || !fits_uintptr(record.remote_alloc_base) ||
      !fits_size(record.remote_alloc_size) || !fits_uintptr(record.loader_tls_entry) ||
      !fits_uintptr(record.loader_release_tls) || !fits_uintptr(record.loader_ntdll_base) ||
      !fits_uintptr(record.loader_release_slot) || !fits_uintptr(record.remote_loader_aux_base) ||
      !fits_size(record.remote_loader_aux_size) || !fits_uintptr(record.import_rollback_block))
  {
    return Result<InjectionResult>::err(ErrorCode::InvalidArgument,
                                        "ManualMap metadata addresses do not fit the host pointer width");
  }

  InjectionResult result{};
  result.image_base_or_module = record.image_base;
  result.module_result = static_cast<std::int64_t>(record.module_result_bits);
  result.stage = static_cast<MapStage>(record.stage);
  result.remote_alloc_base = static_cast<std::uintptr_t>(record.remote_alloc_base);
  result.remote_alloc_size = static_cast<std::size_t>(record.remote_alloc_size);
  result.remote_alloc_kind = static_cast<RemoteAllocKind>(record.remote_alloc_kind);
  result.loader_tls_owned = (record.flags & kMetaDataFlagLoaderTlsOwned) != 0;
  result.loader_aux_separate = (record.flags & kMetaDataFlagLoaderAuxSeparate) != 0;
  result.import_block_freed = (record.flags & kMetaDataFlagImportBlockFreed) != 0;
  result.loader_tls_unlinked = (record.flags & kMetaDataFlagLoaderTlsUnlinked) != 0;
  result.loader_aux_freed = (record.flags & kMetaDataFlagLoaderAuxFreed) != 0;
  result.released = (record.flags & kMetaDataFlagReleased) != 0;
  result.loader_tls_rollback_available = (record.flags & kMetaDataFlagLoaderTlsRollbackAvailable) != 0;
  result.loader_tls_entry = static_cast<std::uintptr_t>(record.loader_tls_entry);
  result.loader_release_tls = static_cast<std::uintptr_t>(record.loader_release_tls);
  result.loader_release_prologue = record.loader_release_prologue;
  result.loader_ntdll_base = static_cast<std::uintptr_t>(record.loader_ntdll_base);
  result.loader_ntdll_size = record.loader_ntdll_size;
  result.loader_release_slot = static_cast<std::uintptr_t>(record.loader_release_slot);
  result.remote_loader_aux_base = static_cast<std::uintptr_t>(record.remote_loader_aux_base);
  result.remote_loader_aux_size = static_cast<std::size_t>(record.remote_loader_aux_size);
  result.import_rollback_block = static_cast<std::uintptr_t>(record.import_rollback_block);
  result.metadata_base = static_cast<std::uintptr_t>(record.metadata_self);
  result.metadata_size = kMetaDataPageSize;
  return Result<InjectionResult>::ok(result);
}

auto meta_data_matches_path(const MetaData& record, std::wstring_view path,
                            const std::optional<ContentHash>& file_content) noexcept -> bool
{
  const bool has_path = record.identity_kind == static_cast<std::uint32_t>(MetaIdentityKind::Path) ||
                        record.identity_kind == static_cast<std::uint32_t>(MetaIdentityKind::PathAndContent);
  const bool has_content = record.identity_kind == static_cast<std::uint32_t>(MetaIdentityKind::Content) ||
                           record.identity_kind == static_cast<std::uint32_t>(MetaIdentityKind::PathAndContent);
  if (!has_path && !has_content)
    return false;

  if (has_path && record.path_length == path.size() && record.path_hash == path_identity(path))
  {
    if (path.size() > kMetaDataPathCapacity)
      return true;  // identity already validated by hash and length
    if (path.size() <= static_cast<std::size_t>(std::numeric_limits<int>::max()) &&
        ::CompareStringOrdinal(record.path.data(), static_cast<int>(path.size()), path.data(),
                               static_cast<int>(path.size()), TRUE) == CSTR_EQUAL)
      return true;
  }
  if (has_content && file_content.has_value() && record.content_size == file_content->size &&
      record.content_hash_lo == file_content->lo && record.content_hash_hi == file_content->hi)
    return true;
  return false;
}

auto write_meta_data(vein::Process& process, std::uintptr_t metadata_address, const MetaData& record) -> Result<void>
{
  if (metadata_address == 0)
    return Result<void>::err(ErrorCode::InvalidArgument, "ManualMap metadata address is zero");
  const auto bytes = encode_meta_data(record);
  RemoteMemory memory(process);
  // The tail page belongs to the image allocation and is zero until first use.
  // Refuse to overwrite a non-zero page so a stale or reused allocation cannot
  // silently clobber caller metadata.
  std::array<std::uint8_t, kMetaDataPageSize> existing{};
  if (auto read = memory.read(metadata_address, existing.data(), existing.size()); !read)
    return Result<void>::err(read.error());
  bool only_progress_change = cave_magic_matches(existing, kMetaDataMagic);
  if (only_progress_change)
  {
    auto previous = decode_meta_data(existing);
    if (!previous)
      return Result<void>::err(ErrorCode::InvalidArgument, "ManualMap metadata page has an unexpected record");
    // Progress updates may change only `flags`; identity, base addresses and
    // release handles must stay identical to the original record.
    MetaData expected = *previous;
    expected.flags = record.flags;
    const auto expected_bytes = encode_meta_data(expected);
    if (!std::equal(expected_bytes.begin(), expected_bytes.end(), bytes.begin()))
      return Result<void>::err(ErrorCode::InvalidArgument,
                               "ManualMap metadata progress update changes more than release flags");
  }
  else if (!all_zero(existing))
  {
    return Result<void>::err(ErrorCode::InvalidArgument, "ManualMap metadata page is not zero-initialized");
  }
  return write_protected(memory, metadata_address, bytes);
}

auto read_target_pe_header(vein::Process& process, std::uintptr_t main_module_base) -> Result<std::vector<std::uint8_t>>
{
  RemoteMemory memory(process);
  std::vector<std::uint8_t> header(0x1000, 0);
  if (auto read = memory.read(main_module_base, header.data(), header.size()); !read)
    return Result<std::vector<std::uint8_t>>::err(read.error());
  std::uint32_t required = 0;
  if (auto check = header_required_bytes(header, required); !check)
    return Result<std::vector<std::uint8_t>>::err(check.error());
  if (required > header.size())
  {
    const std::size_t rounded = (static_cast<std::size_t>(required) + 0xFFFu) & ~0xFFFull;
    header.resize(rounded);
    if (auto read = memory.read(main_module_base, header.data(), header.size()); !read)
      return Result<std::vector<std::uint8_t>>::err(read.error());
  }
  return Result<std::vector<std::uint8_t>>::ok(std::move(header));
}

auto register_manual_map_metadata(vein::Process& process, std::uintptr_t main_module_base,
                                  std::uint64_t metadata_address) -> Result<void>
{
  if (metadata_address == 0)
    return Result<void>::err(ErrorCode::InvalidArgument, "ManualMap metadata address is zero");
  auto header = read_target_pe_header(process, main_module_base);
  if (!header)
    return Result<void>::err(header.error());
  auto parsed = parse_cave_candidates(header.value());
  if (!parsed)
    return Result<void>::err(parsed.error());

  RemoteMemory memory(process);
  for (const auto& candidate : parsed.value())
  {
    std::vector<std::uint8_t> bytes;
    if (auto read = read_cave(memory, main_module_base, candidate, bytes); !read)
      return Result<void>::err(read.error());
    if (cave_magic_matches(bytes, kManualMapInfoMagic))
    {
      auto slots = decode_manual_map_info(bytes);
      if (!slots)
        return Result<void>::err(ErrorCode::InvalidArgument, "target ManualMapInfo cave is corrupted");
      const auto free_slot = std::find(slots->begin(), slots->end(), 0);
      if (free_slot == slots->end())
      {
        const std::size_t capacity = (bytes.size() - kOffInfoSlots) / sizeof(std::uint64_t);
        if (slots->size() >= capacity)
          return Result<void>::err(ErrorCode::RemoteError, "Target ManualMapInfo cave has no free metadata slot");
        slots->push_back(metadata_address);
      }
      else
      {
        *free_slot = metadata_address;
      }
      auto encoded = encode_manual_map_info(bytes.size(), *slots);
      if (encoded.empty())
        return Result<void>::err(ErrorCode::InternalError, "could not encode ManualMapInfo");
      if (auto write = write_protected(memory, main_module_base + candidate.rva, encoded); !write)
        return Result<void>::err(write.error());
      return Result<void>::ok();
    }
    if (!all_zero(bytes))
      continue;
    std::vector<std::uint64_t> slots{metadata_address};
    auto encoded = encode_manual_map_info(bytes.size(), slots);
    if (encoded.empty())
      continue;
    if (auto write = write_protected(memory, main_module_base + candidate.rva, encoded); !write)
      return Result<void>::err(write.error());
    return Result<void>::ok();
  }
  return Result<void>::err(ErrorCode::RemoteError,
                           "No usable zero PE cave (writable section, other section, or header slack) is available");
}

auto find_all_meta_data(vein::Process& process, std::uintptr_t main_module_base) -> Result<std::vector<MetaDataMatch>>
{
  auto header = read_target_pe_header(process, main_module_base);
  if (!header)
    return Result<std::vector<MetaDataMatch>>::err(header.error());
  auto parsed = parse_cave_candidates(header.value());
  if (!parsed)
    return Result<std::vector<MetaDataMatch>>::err(parsed.error());

  RemoteMemory memory(process);
  std::vector<MetaDataMatch> matches;
  const auto wanted_arch = static_cast<std::uint32_t>(process.arch());
  for (const auto& candidate : parsed.value())
  {
    std::vector<std::uint8_t> bytes;
    if (auto read = read_cave(memory, main_module_base, candidate, bytes); !read)
      continue;
    if (!cave_magic_matches(bytes, kManualMapInfoMagic))
      continue;
    auto slots = decode_manual_map_info(bytes);
    if (!slots)
      return Result<std::vector<MetaDataMatch>>::err(ErrorCode::InvalidArgument,
                                                     "target ManualMapInfo cave is corrupted");
    for (std::size_t i = 0; i < slots->size(); ++i)
    {
      const auto address = (*slots)[i];
      if (address == 0 || !fits_uintptr(address))
        continue;
      const bool duplicate = std::any_of(matches.begin(), matches.end(), [address](const MetaDataMatch& match) {
        return match.metadata_address == static_cast<std::uintptr_t>(address);
      });
      if (duplicate)
        continue;
      std::array<std::uint8_t, kMetaDataPageSize> page{};
      if (!memory.read(static_cast<std::uintptr_t>(address), page.data(), page.size()))
        continue;
      auto decoded = decode_meta_data(page);
      if (!decoded || decoded->metadata_self != address || decoded->pid != process.pid() ||
          decoded->arch != wanted_arch)
        continue;
      matches.push_back(MetaDataMatch{candidate, i, static_cast<std::uintptr_t>(address), *decoded});
    }
  }
  return Result<std::vector<MetaDataMatch>>::ok(std::move(matches));
}

auto clear_meta_data_slot(vein::Process& process, std::uintptr_t main_module_base, const CaveCandidate& cave,
                          std::size_t slot_index) -> Result<void>
{
  RemoteMemory memory(process);
  std::vector<std::uint8_t> bytes;
  if (auto read = read_cave(memory, main_module_base, cave, bytes); !read)
    return Result<void>::err(read.error());
  auto slots = decode_manual_map_info(bytes);
  if (!slots || slot_index >= slots->size())
    return Result<void>::err(ErrorCode::InvalidArgument, "target ManualMapInfo cave is invalid");
  (*slots)[slot_index] = 0;
  auto encoded = encode_manual_map_info(bytes.size(), *slots);
  if (encoded.empty())
    return Result<void>::err(ErrorCode::InternalError, "could not encode ManualMapInfo");
  auto write = write_protected(memory, main_module_base + cave.rva, encoded);
  if (!write)
    return Result<void>::err(write.error());
  return Result<void>::ok();
}

}  // namespace vein::cli
