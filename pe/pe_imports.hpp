#pragma once

#include <cstdint>

#include "pe_iterator.hpp"
#include "pe_type.hpp"
#include "pe_type_compat.hpp"
#include "pe_viewer.hpp"

namespace Pe
{
  template <Arch arch, ImgType itype>
  class Imports
  {
   public:
    class ModuleEntry;

    class FunctionEntry
    {
     private:
      const ModuleEntry& m_lib;
      unsigned int m_index;

     public:
      FunctionEntry(const ModuleEntry& lib, const unsigned int index) noexcept : m_lib(lib), m_index(index) {}

      [[nodiscard]] auto lib() const noexcept -> const ModuleEntry&
      {
        return m_lib;
      }

      [[nodiscard]] auto index() const noexcept -> unsigned int
      {
        return m_index;
      }

      [[nodiscard]] auto import_address_table_entry() const noexcept -> const
          typename Types<arch>::import_address_table*  // Import Address Table
      {
        return &m_lib.import_address_table()[m_index];
      }

      [[nodiscard]] auto import_lookup_table_entry() const noexcept -> const
          typename Types<arch>::import_lookup_table*  // Import Lookup Table
      {
        return &m_lib.import_lookup_table()[m_index];
      }

      [[nodiscard]] auto valid() const noexcept -> bool
      {
        const auto* const table = m_lib.import_lookup_table();
        if (!table)
          return false;
        return table[m_index].valid();
      }

      [[nodiscard]] auto type() const noexcept -> ImportType
      {
        return import_lookup_table_entry()->type();
      }

      [[nodiscard]] auto name() const noexcept -> const typename GenericTypes::ImgImportByName*
      {
        if (type() != ImportType::Name)
        {
          return nullptr;
        }

        const Rva rva = import_lookup_table_entry()->name.hintNameRva;
        return m_lib.pe().template by_rva<typename GenericTypes::ImgImportByName>(rva);
      }

      [[nodiscard]] auto address() const noexcept -> std::uint64_t
      {
        if ((m_lib.pe().type() == ImgType::File) && !m_lib.bound())
        {
          return 0;
        }

        return import_lookup_table_entry()->raw;
      }

      [[nodiscard]] auto ordinal() const noexcept -> std::uint16_t
      {
        if (type() != ImportType::Ordinal)
        {
          return 0;
        }

        return import_lookup_table_entry()->ordinal.ord;
      }

      bool operator==(const FunctionEntry& entry) const noexcept
      {
        return index() == entry.index();
      }

      [[nodiscard]] auto operator==([[maybe_unused]]
                                    typename Iterator<FunctionEntry>::TheEnd end) const noexcept -> bool
      {
        return !valid();
      }

      auto operator++() noexcept -> FunctionEntry&
      {
        ++m_index;
        return *this;
      }
    };

    using FunctionIterator = Iterator<FunctionEntry>;

    class ModuleEntry
    {
     private:
      const PeView<arch, itype>& m_pe;
      const typename DirImports::Type* m_descriptor;

     public:
      ModuleEntry(const PeView<arch, itype>& pe, const typename DirImports::Type* const descriptor) noexcept
          : m_pe(pe), m_descriptor(descriptor)
      {
      }

      const PeView<arch, itype>& pe() const noexcept
      {
        return m_pe;
      }

      auto descriptor() const noexcept -> const typename DirImports::Type*
      {
        return m_descriptor;
      }

      [[nodiscard]] auto valid() const noexcept -> bool
      {
        // Terminator descriptor is all-zero. OriginalFirstThunk may be 0 in
        // valid descriptors (loader then uses FirstThunk), so accept any
        // descriptor with a non-zero name/thunk.
        return m_descriptor != nullptr &&
               (m_descriptor->Name != 0 || m_descriptor->FirstThunk != 0 ||
                m_descriptor->OriginalFirstThunk != 0);  // NOLINT
      }

      [[nodiscard]] auto module_name() const noexcept -> const char*
      {
        return m_pe.template by_rva<char>(m_descriptor->Name);
      }

      // Import Address Table:
      const typename Types<arch>::import_address_table* import_address_table() const noexcept
      {
        return m_pe.template by_rva<typename Types<arch>::import_address_table>(m_descriptor->FirstThunk);
      }

      // Import Lookup Table:
      auto import_lookup_table() const noexcept -> const typename Types<arch>::import_lookup_table*
      {
        // OriginalFirstThunk is 0 for some images; the loader then uses FirstThunk.
        const Rva rva = m_descriptor->OriginalFirstThunk != 0 ? m_descriptor->OriginalFirstThunk  // NOLINT
                                                               : m_descriptor->FirstThunk;
        return m_pe.template by_rva<typename Types<arch>::import_lookup_table>(rva);
      }

      auto bound() const noexcept -> bool
      {
        return descriptor()->TimeDateStamp != 0;
      }

      auto operator==(const ModuleEntry& entry) const noexcept -> bool
      {
        return descriptor() == entry.descriptor();
      }

      auto operator==([[maybe_unused]] typename Iterator<ModuleEntry>::TheEnd end) const noexcept -> bool
      {
        return !valid();
      }

      auto operator++() noexcept -> ModuleEntry&
      {
        ++m_descriptor;  // NOLINT
        return *this;
      }

      auto begin() const noexcept -> FunctionIterator
      {
        return FunctionIterator(*this, 0);
      }

      auto end() const noexcept -> typename FunctionIterator::TheEnd
      {
        return {};
      }
    };

    using ModuleIterator = Iterator<ModuleEntry>;

   private:
    const PeView<arch, itype>& m_pe;

   public:
    explicit Imports(const PeView<arch, itype>& pe) noexcept : m_pe(pe) {}

    auto pe() const noexcept -> const PeView<arch, itype>&
    {
      return m_pe;
    }

    [[nodiscard]] auto descriptor() const noexcept -> DirectoryDescriptor<DirImports>
    {
      return m_pe.template directory<DirImports>();
    }

    [[nodiscard]] auto valid() const noexcept -> bool
    {
      return descriptor().valid();
    }

    [[nodiscard]] auto empty() const noexcept -> bool
    {
      const auto importDescriptor = descriptor();
      return importDescriptor.empty() || !importDescriptor.ptr->FirstThunk;
    }

    [[nodiscard]] auto begin() const noexcept -> ModuleIterator
    {
      return ModuleIterator(m_pe, descriptor().ptr);
    }

    [[nodiscard]] auto end() const noexcept -> typename ModuleIterator::TheEnd
    {
      return {};
    }
  };
}  // namespace Pe