#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <vector>

#include "vein/core/arch.hpp"
#include "vein/core/result.hpp"
#include "vein/export.hpp"

namespace vein
{

struct SectionInfo
{
  char name[9]{};
  std::uint32_t virtual_size{0};
  std::uint32_t virtual_address{0};
  std::uint32_t raw_size{0};
  std::uint32_t raw_ptr{0};
  std::uint32_t characteristics{0};
};

struct DirectoryInfo
{
  std::uint32_t rva{0};
  std::uint32_t size{0};
  bool valid() const noexcept
  {
    return rva != 0 && size != 0;
  }
};

// Owns the raw bytes of a DLL and exposes arch-agnostic metadata used by the
// code generators. Internally it keeps a Pe::PeView bound to the image arch.
class Image
{
 public:
  Image() = default;

  // Copy is deep: the owned bytes are duplicated and `data_` is re-bound to
  // the new buffer (the default copy would leave it pointing at the source
  // image's storage). Move keeps the same buffer, so `data_` stays valid.
  Image(const Image& other)
  {
    *this = other;
  }
  auto operator=(const Image& other) -> Image&
  {
    if (this != &other)
    {
      owned_ = other.owned_;
      source_path_ = other.source_path_;
      data_ = owned_;
      arch_ = other.arch_;
      image_base_ = other.image_base_;
      size_of_image_ = other.size_of_image_;
      size_of_headers_ = other.size_of_headers_;
      entry_point_rva_ = other.entry_point_rva_;
      file_alignment_ = other.file_alignment_;
      section_alignment_ = other.section_alignment_;
      is_dll_ = other.is_dll_;
      sections_ = other.sections_;
      for (int i = 0; i < 16; ++i)
        directories_[i] = other.directories_[i];
    }
    return *this;
  }
  Image(Image&&) noexcept = default;
  auto operator=(Image&&) noexcept -> Image& = default;

  // Loads from disk; the source path is remembered so LoadLibraryX can hand
  // it to the target as a wide path string.
  VEIN_API static auto load_file(const std::filesystem::path& path) -> Result<Image>;

  // Path the image was loaded from (empty when built from memory).
  [[nodiscard]] auto source_path() const noexcept -> const std::filesystem::path&
  {
    return source_path_;
  }
  VEIN_API static auto from_memory(std::span<const std::uint8_t> data) -> Result<Image>;

  [[nodiscard]] auto arch() const noexcept -> Arch
  {
    return arch_;
  }
  [[nodiscard]] auto bytes() const noexcept -> std::span<const std::uint8_t>
  {
    return data_;
  }

  [[nodiscard]] auto image_base() const noexcept -> std::uint64_t
  {
    return image_base_;
  }
  [[nodiscard]] auto size_of_image() const noexcept -> std::uint64_t
  {
    return size_of_image_;
  }
  [[nodiscard]] auto size_of_headers() const noexcept -> std::uint32_t
  {
    return size_of_headers_;
  }
  [[nodiscard]] auto entry_point_rva() const noexcept -> std::uint32_t
  {
    return entry_point_rva_;
  }

  [[nodiscard]] auto sections() const noexcept -> const std::vector<SectionInfo>&
  {
    return sections_;
  }
  [[nodiscard]] VEIN_API auto directory(std::uint32_t id) const noexcept -> DirectoryInfo;

  [[nodiscard]] auto file_alignment() const noexcept -> std::uint32_t
  {
    return file_alignment_;
  }
  [[nodiscard]] auto section_alignment() const noexcept -> std::uint32_t
  {
    return section_alignment_;
  }

  [[nodiscard]] auto is_dll() const noexcept -> bool
  {
    return is_dll_;
  }

 private:
  auto init() -> Result<void>;

  std::vector<std::uint8_t> owned_;
  std::filesystem::path source_path_{};
  std::span<const std::uint8_t> data_{};
  Arch arch_{Arch::Unknown};

  std::uint64_t image_base_{0};
  std::uint64_t size_of_image_{0};
  std::uint32_t size_of_headers_{0};
  std::uint32_t entry_point_rva_{0};
  std::uint32_t file_alignment_{0};
  std::uint32_t section_alignment_{0};
  bool is_dll_{false};

  std::vector<SectionInfo> sections_{};
  std::optional<DirectoryInfo> directories_[16]{};
};

}  // namespace vein
