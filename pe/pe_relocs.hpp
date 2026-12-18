#ifndef INSOMNIANEXT_PE_RELOCS_HPP
#define INSOMNIANEXT_PE_RELOCS_HPP

#include "pe_iterator.hpp"
#include "pe_type.hpp"
#include "pe_type_compat.hpp"

namespace Pe
{
  template <Arch arch, ImgType itype>
  class Relocs
  {
   public:
    class PageEntry;

    class RelocEntry
    {

     private:
      const PageEntry& m_page;
      unsigned int m_index;


       public:
        RelocEntry(const PageEntry& page, const unsigned int index) noexcept : m_page(page), m_index(index) {}

        auto page() const noexcept -> const PageEntry&
        {
          return m_page;
        }

        auto reloc() const noexcept -> const Reloc*
        {
          const auto* const relocs = reinterpret_cast<const Reloc*>(m_page.descriptor() + 1);
          return &relocs[m_index];
        }

        auto addr() const noexcept -> const void*
        {
          return static_cast<const unsigned char*>(page().page()) + reloc()->offsetInPage;
        }

        [[nodiscard]] auto valid() const noexcept -> bool
        {
          return m_index < m_page.count();
        }

        auto operator==(const RelocEntry& entry) const noexcept -> bool
        {
          return m_index == entry.m_index;
        }

        auto operator++() noexcept -> RelocEntry&
        {
          ++m_index;
          return *this;
        }
      };

    using RelocIterator = Iterator<RelocEntry>;

    class PageEntry
    {
     private:
      const Relocs& m_relocs;
      const typename DirRelocs::Type* m_entry;


       public:
        PageEntry(const Relocs& relocs, const typename DirRelocs::Type* entry) noexcept
            : m_relocs(relocs), m_entry(entry)
        {
        }

        auto valid() const noexcept -> bool
        {
          return m_entry != nullptr && m_entry->VirtualAddress != 0 &&
                 m_entry->SizeOfBlock >= sizeof(typename DirRelocs::Type);
        }

        auto descriptor() const noexcept -> const typename DirRelocs::Type*
        {
          return m_entry;
        }

        auto page() const noexcept -> const void*
        {
          return m_relocs.pe().template by_rva<void>(m_entry->VirtualAddress);
        }

        auto count() const noexcept -> std::size_t
        {
          if (!valid())
          {
            return 0;
          }

            return (m_entry->SizeOfBlock - sizeof(*m_entry)) /
                   sizeof(Reloc);  // Without trailing empty element
          }

        auto operator==(const PageEntry& entry) const noexcept -> bool
        {
          return descriptor() == entry.descriptor();
        }

        auto operator==([[maybe_unused]] typename Iterator<PageEntry>::TheEnd end) const noexcept -> bool
        {
          return !valid();
        }

        auto operator++() noexcept -> PageEntry&
        {
          m_entry = reinterpret_cast<const typename DirRelocs::Type*>(
              reinterpret_cast<const unsigned char*>(m_entry) + m_entry->SizeOfBlock);
          return *this;
        }

        auto begin() const noexcept -> RelocIterator
        {
          return RelocIterator(*this, 0);
        }

        auto end() const noexcept -> RelocIterator
        {
          return RelocIterator(*this, count());
        }
      };

    using PageIterator = Iterator<PageEntry>;


   private:
    const PeView<arch, itype>& m_pe;
    const DirectoryDescriptor<DirRelocs> m_descriptor;


   public:
    explicit Relocs(const PeView<arch, itype>& pe) noexcept
        : m_pe(pe), m_descriptor(pe.template directory<DirRelocs>())
    {
    }

    auto pe() const noexcept -> const PeView<arch, itype>&
    {
      return m_pe;
    }

    [[nodiscard]] auto descriptor() const noexcept -> DirectoryDescriptor<DirRelocs>
    {
      return m_descriptor;
    }

    [[nodiscard]] auto valid() const noexcept -> bool
    {
      return m_descriptor.valid();
    }

    auto begin() const noexcept -> PageIterator
    {
      return PageIterator(*this, m_descriptor.ptr);
    }

  auto end() const noexcept -> typename PageIterator::TheEnd
  {
    return {};
  }
};
}  // namespace Pe

#endif  // INSOMNIANEXT_PE_RELOCS_HPP