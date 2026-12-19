#pragma once

#include <cstdint>
#include <optional>
#include <span>

#include "pe_type.hpp"

namespace Pe
{
  template <Arch arch>
  class PeHeaders : public PeMagic
  {
   public:
    using Types = Types<arch>;
    using DosHeader = typename Types::DosHeader;
    using NtHeaders = typename Types::NtHeaders;
    using OptHeader = typename Types::OptHeader;
    static constexpr auto k_magic = Types::k_magic;

   private:
    std::span<const std::uint8_t> data_{};

   public:
    constexpr PeHeaders() noexcept = default;
    constexpr explicit PeHeaders(std::span<const std::uint8_t> data) noexcept : data_(data) {}

    static auto load(std::span<const std::uint8_t> data) -> std::optional<PeHeaders<arch>>
    {
      if (data.size() < sizeof(DosHeader))
        return std::nullopt;
      return PeHeaders<arch>(data);
    }

    [[nodiscard]] constexpr auto dos() const noexcept -> const DosHeader*
    {
      if (data_.size() < sizeof(DosHeader))
        return nullptr;
      return reinterpret_cast<const DosHeader*>(data_.data());
    }

    [[nodiscard]] constexpr auto nt() const noexcept -> const NtHeaders*
    {
      const auto* const dosHeader = dos();
      if (!dosHeader || dosHeader->e_magic != k_mz || dosHeader->e_lfanew <= 0)
        return nullptr;
      const auto offset = static_cast<std::size_t>(dosHeader->e_lfanew);
      if (offset > data_.size() || (data_.size() - offset) < sizeof(NtHeaders))
        return nullptr;
      return reinterpret_cast<const NtHeaders*>(data_.data() + offset);
    }

    [[nodiscard]] constexpr auto opt() const noexcept -> const OptHeader*
    {
      const auto* const ntHeader = nt();
      if (!ntHeader || ntHeader->Signature != k_pe)
        return nullptr;
      return &ntHeader->OptionalHeader;
    }

    [[nodiscard]] constexpr auto valid() const noexcept -> bool
    {
      const auto* const optHeader = opt();
      if (!optHeader || optHeader->Magic != k_magic)
        return false;
      const auto* const ntHeader = nt();
      if (!ntHeader)
        return false;
      // Optional header must fit inside the buffer, and the section table
      // (NumberOfSections headers of 40 bytes each) must fit as well.
      const auto* const dosHeader = dos();
      if (!dosHeader)
        return false;
      // e_lfanew points at the PE signature; the optional header follows the
      // 4-byte signature and the 20-byte IMAGE_FILE_HEADER.
      const std::size_t optOffset = static_cast<std::size_t>(dosHeader->e_lfanew) + sizeof(std::uint32_t) +
                                    sizeof(ImageFileHeader);
      if (optOffset > data_.size() || (data_.size() - optOffset) < sizeof(OptHeader))
        return false;
      const std::size_t sectionsOffset = optOffset + ntHeader->FileHeader.SizeOfOptionalHeader;
      const std::size_t sectionsSize =
          static_cast<std::size_t>(ntHeader->FileHeader.NumberOfSections) * sizeof(ImageSectionHeader);
      if (sectionsOffset > data_.size() || (data_.size() - sectionsOffset) < sectionsSize)
        return false;
      return true;
    }

    [[nodiscard]] constexpr auto data() const noexcept -> std::span<const std::uint8_t>
    {
      return data_;
    }

    constexpr auto operator->() const noexcept -> const PeHeaders*
    {
      return this;
    }

    constexpr auto operator->() noexcept -> PeHeaders*
    {
      return this;
    }
  };
}  // namespace Pe
