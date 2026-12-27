#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "vein/core/arch.hpp"
#include "vein/core/result.hpp"
#include "vein/process/process.hpp"
#include "vein/vein.hpp"

namespace vein::cli
{

// One `ManualMapInfo` lives in a PE cave of the target main image (fallback
// order: writable section tail -> other section tail -> PE header slack).
// Its flexible `metadata_list[]` holds remote addresses of per-image MetaData
// records; zero marks an empty slot. `MetaData` itself lives in a reserved
// tail page of the mapped image allocation and is freed together with it.
inline constexpr std::uint64_t kManualMapInfoMagic = 0x46494D4D4E494556ull;  // "VEINMMIF"
inline constexpr std::uint32_t kManualMapInfoVersion = 1;
inline constexpr std::size_t kManualMapInfoHeaderSize = 0x18;
inline constexpr std::size_t kMinCaveSize = kManualMapInfoHeaderSize + sizeof(std::uint64_t);
inline constexpr std::size_t kMaxCaveSize = 0x1000;

inline constexpr std::uint64_t kMetaDataMagic = 0x4154454D4E494556ull;  // "VEINMETA"
inline constexpr std::uint32_t kMetaDataVersion = 1;
inline constexpr std::size_t kMetaDataPageSize = 0x1000;
inline constexpr std::size_t kMetaDataPathCapacity = 1024;

inline constexpr std::uint32_t kMetaDataFlagLoaderTlsOwned = 1u << 0;
inline constexpr std::uint32_t kMetaDataFlagLoaderAuxSeparate = 1u << 1;
inline constexpr std::uint32_t kMetaDataFlagImportBlockFreed = 1u << 2;
inline constexpr std::uint32_t kMetaDataFlagLoaderTlsUnlinked = 1u << 3;
inline constexpr std::uint32_t kMetaDataFlagLoaderAuxFreed = 1u << 4;
inline constexpr std::uint32_t kMetaDataFlagReleased = 1u << 5;
inline constexpr std::uint32_t kMetaDataFlagLoaderTlsRollbackAvailable = 1u << 6;
inline constexpr std::uint32_t kMetaDataKnownFlags =
    kMetaDataFlagLoaderTlsOwned | kMetaDataFlagLoaderAuxSeparate | kMetaDataFlagImportBlockFreed |
    kMetaDataFlagLoaderTlsUnlinked | kMetaDataFlagLoaderAuxFreed | kMetaDataFlagReleased |
    kMetaDataFlagLoaderTlsRollbackAvailable;

enum class MetaIdentityKind : std::uint32_t
{
  Path = 1,
  Content = 2,
  PathAndContent = 3,
};

struct ContentHash
{
  std::uint64_t lo{0};
  std::uint64_t hi{0};
  std::uint64_t size{0};
};

struct MetaData
{
  std::uint64_t magic{0};
  std::uint64_t checksum{0};
  std::uint64_t metadata_self{0};
  std::uint64_t image_base{0};
  std::uint64_t remote_alloc_base{0};
  std::uint64_t remote_alloc_size{0};
  std::uint64_t import_rollback_block{0};
  std::uint64_t loader_tls_entry{0};
  std::uint64_t loader_release_tls{0};
  std::uint64_t loader_release_prologue{0};
  std::uint64_t loader_ntdll_base{0};
  std::uint64_t loader_ntdll_size{0};
  std::uint64_t loader_release_slot{0};
  std::uint64_t remote_loader_aux_base{0};
  std::uint64_t remote_loader_aux_size{0};
  std::uint64_t path_hash{0};
  std::uint64_t content_hash_lo{0};
  std::uint64_t content_hash_hi{0};
  std::uint64_t content_size{0};
  std::uint64_t module_result_bits{0};
  std::uint32_t pid{0};
  std::uint32_t arch{0};
  std::uint32_t version{kMetaDataVersion};
  std::uint32_t flags{0};
  std::uint32_t remote_alloc_kind{0};
  std::uint32_t stage{0};
  std::uint32_t identity_kind{static_cast<std::uint32_t>(MetaIdentityKind::Path)};
  std::uint32_t path_length{0};
  std::array<wchar_t, kMetaDataPathCapacity> path{};
};

enum class CaveKind : std::uint8_t
{
  SectionWritable,
  SectionOther,
  Header,
};

struct CaveCandidate
{
  std::uint32_t rva{0};
  std::uint32_t size{0};
  CaveKind kind{CaveKind::SectionOther};
};

struct MetaDataMatch
{
  CaveCandidate cave{};
  std::size_t slot_index{0};
  std::uintptr_t metadata_address{0};
  MetaData data{};
};

// Case-insensitive FNV-1a over UTF-16 code units.
[[nodiscard]] auto path_identity(std::wstring_view path) -> std::uint64_t;

// SHA-256 of raw PE bytes, truncated to 128 bits. `size` is the raw byte size.
[[nodiscard]] auto content_hash_bytes(std::span<const std::uint8_t> bytes) -> vein::Result<ContentHash>;
[[nodiscard]] auto content_hash_file(const std::filesystem::path& path) -> vein::Result<ContentHash>;

// Parses the target PE headers and returns cave candidates in fallback order:
// writable non-discardable section tails, other non-discardable section tails,
// then PE header slack. `header` must contain the full section table.
[[nodiscard]] auto parse_cave_candidates(std::span<const std::uint8_t> header)
    -> vein::Result<std::vector<CaveCandidate>>;

[[nodiscard]] auto encode_manual_map_info(std::size_t cave_size, std::span<const std::uint64_t> slots)
    -> std::vector<std::uint8_t>;
[[nodiscard]] auto decode_manual_map_info(std::span<const std::uint8_t> cave_bytes)
    -> std::optional<std::vector<std::uint64_t>>;

[[nodiscard]] auto make_meta_data(const vein::InjectionResult& result, std::uintptr_t metadata_self,
                                  std::wstring_view path, MetaIdentityKind identity, const ContentHash& content,
                                  std::uint32_t pid, vein::Arch arch) -> MetaData;
[[nodiscard]] auto encode_meta_data(const MetaData& record) -> std::array<std::uint8_t, kMetaDataPageSize>;
[[nodiscard]] auto decode_meta_data(std::span<const std::uint8_t> bytes) -> std::optional<MetaData>;
[[nodiscard]] auto injection_result_from_meta_data(const MetaData& record) -> vein::Result<vein::InjectionResult>;
[[nodiscard]] auto meta_data_flags_from_result(const vein::InjectionResult& result) -> std::uint32_t;
[[nodiscard]] auto meta_data_matches_path(const MetaData& record, std::wstring_view path,
                                           const std::optional<ContentHash>& file_content) noexcept -> bool;

[[nodiscard]] auto write_meta_data(vein::Process& process, std::uintptr_t metadata_address, const MetaData& record)
    -> vein::Result<void>;
// Adds `metadata_address` to the target ManualMapInfo slot list, initializing
// the first usable zero cave if no valid list exists yet.
[[nodiscard]] auto register_manual_map_metadata(vein::Process& process, std::uintptr_t main_module_base,
                                                std::uint64_t metadata_address) -> vein::Result<void>;
// Reads every MetaData referenced by valid ManualMapInfo lists; released
// images drop out because their page is freed together with the allocation.
[[nodiscard]] auto find_all_meta_data(vein::Process& process, std::uintptr_t main_module_base)
    -> vein::Result<std::vector<MetaDataMatch>>;
// Clears one slot from a ManualMapInfo cave (recomputes its checksum).
[[nodiscard]] auto clear_meta_data_slot(vein::Process& process, std::uintptr_t main_module_base,
                                        const CaveCandidate& cave, std::size_t slot_index) -> vein::Result<void>;

// Reads and validates a remote PE header for `parse_cave_candidates`.
[[nodiscard]] auto read_target_pe_header(vein::Process& process, std::uintptr_t main_module_base)
    -> vein::Result<std::vector<std::uint8_t>>;

}  // namespace vein::cli
