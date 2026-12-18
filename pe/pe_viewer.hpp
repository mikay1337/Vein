#ifndef INSOMNIANEXT_PE_VIEWER_HPP
#define INSOMNIANEXT_PE_VIEWER_HPP

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>

#include "pe_headers.hpp"
#include "pe_sections.hpp"
#include "pe_type.hpp"
#include "pe_type_compat.hpp"

namespace Pe
{

  template <Arch, ImgType>
  class Imports;
  template <Arch, ImgType>
  class DelayedImports;
  template <Arch, ImgType>
  class BoundImports;
  template <Arch, ImgType>
  class Exports;
  template <Arch, ImgType>
  class Relocs;
  template <Arch, ImgType>
  class Exceptions;
  template <Arch, ImgType>
  class Tls;
  template <Arch, ImgType>
  class Debug;
  template <Arch, ImgType>
  class LoadConfig;

  template <Arch arch, ImgType itype>
  class PeView
  {
   public:
    using ImgDataDir = typename GenericTypes::ImgDataDir;

    PeView() = default;

    PeView(std::span<const std::uint8_t> data) noexcept : data_(data) {}

    PeView(const void* data, std::size_t size = (std::numeric_limits<std::size_t>::max)()) noexcept
        : data_(static_cast<const std::uint8_t*>(data), data ? size : 0)
    {
    }

    static auto load_from(std::span<const std::uint8_t> data) noexcept -> PeView<arch, itype>
    {
      return PeView<arch, itype>(data);
    }

    static auto load_from(const void* data,
                          std::size_t size = (std::numeric_limits<std::size_t>::max)()) noexcept
        -> PeView<arch, itype>
    {
      return PeView<arch, itype>(data, size);
    }

    [[nodiscard]] auto headers() const noexcept -> PeHeaders<arch>
    {
      return PeHeaders<arch>(data_);
    }

    [[nodiscard]] auto valid() const noexcept -> bool
    {
      return headers().valid();
    }

    [[nodiscard]] static constexpr auto type() noexcept -> ImgType
    {
      return itype;
    }

    [[nodiscard]] static constexpr auto architecture() noexcept -> Arch
    {
      return arch;
    }

    template <typename T>
    auto by_rva(const Rva rva) const noexcept -> T*
    {
      if constexpr (itype == ImgType::Module)
      {
        return by_offset<T>(static_cast<std::int32_t>(rva));
      }

      const auto* const optHdr = headers().opt();
      if (!optHdr)
      {
        return nullptr;
      }

      const auto fileAlignment = optHdr->FileAlignment;
      const auto sectionAlignment = optHdr->SectionAlignment;

      constexpr auto k_minimalSectionAlignment = 512U;
      for (const auto& sec : sections())
      {
        const auto sizeOnDisk = sec.SizeOfRawData;
        // Misc.VirtualSize is 0 for some images; fall back to raw size.
        const auto sizeInMem = sec.Misc.VirtualSize != 0 ? sec.Misc.VirtualSize : sizeOnDisk;

        unsigned long long sectionBase = 0;
        unsigned long long sectionSize = 0;
        unsigned long long sectionOffset = 0;
        if (sectionAlignment >= k_minimalSectionAlignment)
        {
          sectionBase = Align::alignDown<unsigned long long>(sec.VirtualAddress, sectionAlignment);
          const auto alignedFileSize = Align::alignUp<unsigned long long>(sizeOnDisk, fileAlignment);
          const auto alignedSectionSize = Align::alignUp<unsigned long long>(sizeInMem, sectionAlignment);
          sectionSize = (alignedFileSize > alignedSectionSize) ? alignedSectionSize : alignedFileSize;
          sectionOffset =
              Align::alignDown<unsigned long long>(sec.PointerToRawData, k_minimalSectionAlignment);
        }
        else
        {
          sectionBase = sec.VirtualAddress;
          sectionSize = (sizeOnDisk > sizeInMem) ? sizeInMem : sizeOnDisk;
          sectionOffset = sec.PointerToRawData;
        }

        if ((rva >= sectionBase) && (rva < sectionBase + sectionSize))
        {
          const unsigned long long fileOffset = sectionOffset + (rva - sectionBase);
          if (fileOffset > data_.size() || sizeof(T) > (data_.size() - fileOffset))
            return nullptr;
          return reinterpret_cast<T*>(const_cast<std::uint8_t*>(data_.data() + fileOffset));
        }
      }

      return nullptr;
    }

    template <typename T>
    auto byRva(const Rva rva) const noexcept -> T*
    {
      return by_rva<T>(rva);
    }

    template <typename T>
    auto by_offset(std::int32_t offset) const noexcept -> T*
    {
      if (!data_.data() || offset < 0)
      {
        return nullptr;
      }
      const auto off = static_cast<std::size_t>(offset);
      if (off > data_.size() || sizeof(T) > (data_.size() - off))
      {
        return nullptr;
      }
      return reinterpret_cast<T*>(const_cast<std::uint8_t*>(data_.data() + off));
    }

    template <typename T>
    auto byOffset(std::int32_t offset) const noexcept -> T*
    {
      return by_offset<T>(offset);
    }

    auto directory(std::size_t id) const noexcept -> const ImgDataDir*
    {
      const auto* const optHdr = headers().opt();
      if (!optHdr || id >= K_IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
      {
        return nullptr;
      }
      return &optHdr->DataDirectory[id];
    }

    template <typename DirType>
    auto directory() const noexcept -> DirectoryDescriptor<DirType>
    {
      const auto* const directoryHeader = directory(DirType::k_id);
      if (!directoryHeader || !directoryHeader->Size || !directoryHeader->VirtualAddress)
      {
        return {};
      }

      return DirectoryDescriptor<DirType>{by_rva<typename DirType::Type>(directoryHeader->VirtualAddress),
                                          directoryHeader->Size};
    }

    [[nodiscard]] auto image_base() const noexcept -> std::uint64_t
    {
      const auto* const optHdr = headers().opt();
      return optHdr ? optHdr->ImageBase : 0;
    }

    [[nodiscard]] auto imageBase() const noexcept -> std::uint64_t
    {
      return image_base();
    }

    [[nodiscard]] auto image_size() const noexcept -> std::uint64_t
    {
      const auto* const optHdr = headers().opt();
      return optHdr ? optHdr->SizeOfImage : 0;
    }

    [[nodiscard]] auto imageSize() const noexcept -> std::uint64_t
    {
      return image_size();
    }

    [[nodiscard]] auto entry_point() const noexcept -> std::uint64_t
    {
      const auto* const optHdr = headers().opt();
      if (!optHdr)
      {
        return 0;
      }
      return static_cast<std::uint64_t>(
          reinterpret_cast<std::uintptr_t>(by_rva<void>(optHdr->AddressOfEntryPoint)));
    }

    [[nodiscard]] auto entryPoint() const noexcept -> std::uint64_t
    {
      return entry_point();
    }

    [[nodiscard]] auto data() const noexcept -> const std::uint8_t*
    {
      return data_.data();
    }

    [[nodiscard]] auto size() const noexcept -> std::size_t
    {
      return data_.size();
    }

    [[nodiscard]] auto sections() const noexcept -> Sections;
    [[nodiscard]] auto imports() const noexcept -> Imports<arch, itype>;
    [[nodiscard]] auto delayed_imports() const noexcept -> DelayedImports<arch, itype>;
    [[nodiscard]] auto bound_imports() const noexcept -> BoundImports<arch, itype>;
    [[nodiscard]] auto exports() const noexcept -> Exports<arch, itype>;
    [[nodiscard]] auto relocs() const noexcept -> Relocs<arch, itype>;
    [[nodiscard]] auto exceptions() const noexcept -> Exceptions<arch, itype>;
    [[nodiscard]] auto tls() const noexcept -> Tls<arch, itype>;
    [[nodiscard]] auto debug() const noexcept -> Debug<arch, itype>;
    [[nodiscard]] auto load_config() const noexcept -> LoadConfig<arch, itype>;

   private:
    std::span<const std::uint8_t> data_{};
  };

}  // namespace Pe

#endif  // INSOMNIANEXT_PE_VIEWER_HPP
