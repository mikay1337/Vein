#ifndef INSOMNIANEXT_PE_HPP
#define INSOMNIANEXT_PE_HPP

#include <cstdint>
#include <optional>
#include <span>

// clang-format off
#include "pe_type_compat.hpp"
#include "pe_type.hpp"
#include "pe_headers.hpp"
#include "pe_sections.hpp"
#include "pe_viewer.hpp"
#include "pe_imports.hpp"
#include "pe_delayed_imports.hpp"
#include "pe_bound_imports.hpp"
#include "pe_exports.hpp"
#include "pe_relocs.hpp"
#include "pe_exceptions.hpp"
#include "pe_tls.hpp"
#include "pe_debug.hpp"
#include "pe_load_config.hpp"
// clang-format on

namespace Pe
{

  using Pe32File = PeView<Arch::X32, ImgType::File>;
  using Pe32Module = PeView<Arch::X32, ImgType::Module>;
  using Pe64File = PeView<Arch::X64, ImgType::File>;
  using Pe64Module = PeView<Arch::X64, ImgType::Module>;

  template <Arch arch = Arch::Native>
  inline auto LoadFromFile(std::span<const std::uint8_t> data) -> std::optional<PeView<arch, ImgType::File>>
  {
    PeView<arch, ImgType::File> pe{data};
    if (!pe.valid())
      return std::nullopt;
    return pe;
  }

  template <Arch arch = Arch::Native>
  inline auto LoadFromModule(const void* data) -> std::optional<PeView<arch, ImgType::Module>>
  {
    PeView<arch, ImgType::Module> pe{data};
    if (!pe.valid())
      return std::nullopt;
    return pe;
  }

  template <Arch arch, ImgType itype>
  inline auto PeView<arch, itype>::sections() const noexcept -> Sections
  {
    const auto* const ntHdr = headers().nt();
    if (!ntHdr)
    {
      return {};
    }
    const auto* const firstSection = imageFirstSection(ntHdr);
    if (!firstSection)
    {
      return {};
    }
    if (!headers().valid())
    {
      return {};
    }
    const auto count = static_cast<std::size_t>(ntHdr->FileHeader.NumberOfSections);
    return Sections(firstSection, count);
  }

  template <Arch arch, ImgType itype>
  inline auto PeView<arch, itype>::imports() const noexcept -> Imports<arch, itype>
  {
    return Imports<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline auto PeView<arch, itype>::delayed_imports() const noexcept -> DelayedImports<arch, itype>
  {
    return DelayedImports<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline auto PeView<arch, itype>::bound_imports() const noexcept -> BoundImports<arch, itype>
  {
    return BoundImports<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline auto PeView<arch, itype>::exports() const noexcept -> Exports<arch, itype>
  {
    return Exports<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline auto PeView<arch, itype>::relocs() const noexcept -> Relocs<arch, itype>
  {
    return Relocs<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline auto PeView<arch, itype>::exceptions() const noexcept -> Exceptions<arch, itype>
  {
    return Exceptions<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline auto PeView<arch, itype>::tls() const noexcept -> Tls<arch, itype>
  {
    return Tls<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline auto PeView<arch, itype>::debug() const noexcept -> Debug<arch, itype>
  {
    return Debug<arch, itype>(*this);
  }

  template <Arch arch, ImgType itype>
  inline auto PeView<arch, itype>::load_config() const noexcept -> LoadConfig<arch, itype>
  {
    return LoadConfig<arch, itype>(*this);
  }
}  // namespace Pe

#endif