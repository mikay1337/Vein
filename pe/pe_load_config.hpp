#pragma once

#include "pe_type.hpp"
#include "pe_type_compat.hpp"
#include "pe_viewer.hpp"

namespace Pe
{

  template <Arch arch, ImgType itype>
  class LoadConfig
  {
   private:
    DirectoryDescriptor<DirLoadConfig<arch>> m_descriptor{};

   public:
    explicit LoadConfig(const PeView<arch, itype>& pe) noexcept
        : m_descriptor(pe.template directory<DirLoadConfig<arch>>())
    {
    }

    [[nodiscard]] auto valid() const noexcept -> bool { return m_descriptor.valid(); }

    [[nodiscard]] auto descriptor() const noexcept -> DirectoryDescriptor<DirLoadConfig<arch>>
    {
      return m_descriptor;
    }

    [[nodiscard]] auto get() const noexcept -> const typename DirLoadConfig<arch>::Type*
    {
      return m_descriptor.ptr;
    }

    template <typename Self>
    [[nodiscard]] static auto security_cookie_offset_of_impl(Self&&) noexcept -> std::size_t
    {
      using Dir = typename std::decay_t<Self>::Type;
      return offsetof(Dir, SecurityCookie);
    }
  };

  template <Arch arch>
  constexpr std::size_t k_load_config_security_cookie_offset = offsetof(typename Types<arch>::LoadConfigDir, SecurityCookie);

}  // namespace Pe
