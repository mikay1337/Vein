#ifndef INSOMNIANEXT_PE_DELAYED_IMPORTS_HPP
#define INSOMNIANEXT_PE_DELAYED_IMPORTS_HPP

#include <cstdint>

#include "pe_iterator.hpp"
#include "pe_type.hpp"
#include "pe_type_compat.hpp"
#include "pe_viewer.hpp"

namespace Pe
{

  template <Arch arch, ImgType itype>
  class DelayedImports
  {
   public:
    class ModuleEntry;

    class FunctionEntry
    {

     private:
      const ModuleEntry& m_lib;
      std::size_t m_index;


       public:
        FunctionEntry(const ModuleEntry& lib, const unsigned int index) noexcept : m_lib(lib), m_index(index)
        {
        }

        auto lib() const noexcept -> const ModuleEntry&
        {
          return m_lib;
        }

        [[nodiscard]] auto index() const noexcept -> std::size_t
        {
          return m_index;
        }

        auto import_address_table_entry() const noexcept -> const
            typename Types<arch>::ImportAddressTableEntry*
        {
          return &m_lib.import_address_table()[m_index];
        }

        auto import_name_table_entry() const noexcept -> const typename Types<arch>::ImportNameTableEntry*
        {
          return &m_lib.import_name_table()[m_index];
        }

        [[nodiscard]] auto valid() const noexcept -> bool
        {
          const auto* const table = m_lib.import_name_table();
          if (!table)
            return false;
          return table[m_index].valid();
        }

        [[nodiscard]] auto type() const noexcept -> ImportType
        {
          return import_name_table_entry()->type();
        }

        [[nodiscard]] auto name() const noexcept -> const typename GenericTypes::ImgImportByName*
        {
          if (type() != ImportType::Name)
          {
            return nullptr;
          }

            const Rva rva = import_name_table_entry()->name.hintNameRva;
            return m_lib.pe().template by_rva<typename GenericTypes::ImgImportByName>(rva);
          }

        [[nodiscard]] auto address() const noexcept -> std::uint64_t
        {
          return import_address_table_entry()->raw;
        }

        [[nodiscard]] auto ordinal() const noexcept -> std::size_t
        {
          if (type() != ImportType::Ordinal)
          {
            return 0;
          }

            return import_name_table_entry()->ordinal.ord;
          }

        auto operator==(const FunctionEntry& entry) const noexcept -> bool
        {
          return index() == entry.index();
        }

        auto operator==([[maybe_unused]] typename Iterator<FunctionEntry>::TheEnd end) const noexcept -> bool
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
      const typename DirDelayedImports::Type* m_descriptor;


       public:
        ModuleEntry(const PeView<arch, itype>& pe,
                    const typename DirDelayedImports::Type* const descriptor) noexcept
            : m_pe(pe), m_descriptor(descriptor)
        {
        }

        auto pe() const noexcept -> const PeView<arch, itype>&
        {
          return m_pe;
        }

        auto descriptor() const noexcept -> const typename DirDelayedImports::Type*
        {
          return m_descriptor;
        }

        [[nodiscard]] auto valid() const noexcept -> bool
        {
          return m_descriptor != nullptr && m_descriptor->DllNameRVA != 0;
        }

        // Old-style delay descriptors store VAs instead of RVAs (RvaBased == 0).
        [[nodiscard]] auto to_rva(std::uint32_t value) const noexcept -> Rva
        {
          if (m_descriptor->Attributes.Bits.RvaBased != 0)
            return value;
          const auto imageBase = m_pe.image_base();
          return value >= imageBase ? static_cast<Rva>(value - imageBase) : value;
        }

        [[nodiscard]] auto module_name() const noexcept -> const char*
        {
          return m_pe.template by_rva<char>(to_rva(m_descriptor->DllNameRVA));
        }

        // Import Address Table:
        auto import_address_table() const noexcept -> const typename Types<arch>::ImportAddressTableEntry*
        {
          return m_pe.template by_rva<typename Types<arch>::ImportAddressTableEntry>(
              to_rva(m_descriptor->ImportAddressTableRVA));
        }

        // Import Name Table:
        auto import_name_table() const noexcept -> const typename Types<arch>::ImportNameTableEntry*
        {
          return m_pe.template by_rva<typename Types<arch>::ImportNameTableEntry>(
              to_rva(m_descriptor->ImportNameTableRVA));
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
          ++m_descriptor;
          return *this;
        }

        auto begin() const noexcept -> FunctionIterator
        {
          return FunctionIterator(*this, 0);
        }

        auto end() const noexcept -> typename Iterator<ModuleEntry>::TheEnd
        {
          return {};
        }
      };

    using ModuleIterator = Iterator<ModuleEntry>;


   private:
    const PeView<arch, itype>& m_pe;


   public:
    explicit DelayedImports(const PeView<arch, itype>& pe) noexcept : m_pe(pe) {}

    auto pe() const noexcept -> const PeView<arch, itype>&
    {
      return m_pe;
    }

    [[nodiscard]] auto descriptor() const noexcept -> DirectoryDescriptor<DirDelayedImports>
    {
      return m_pe.template directory<DirDelayedImports>();
    }

    [[nodiscard]] auto valid() const noexcept -> bool
    {
      return descriptor().valid();
    }

    [[nodiscard]] auto empty() const noexcept -> bool
    {
      const auto importDescriptor = descriptor();
      return importDescriptor.empty() || !importDescriptor.ptr->DllNameRVA;
    }

    auto begin() const noexcept -> ModuleIterator
    {
      return ModuleIterator(m_pe, descriptor().ptr);
    }

    auto end() const noexcept -> typename ModuleIterator::TheEnd
    {
      return {};
    }
  };

}  // namespace Pe

#endif  // INSOMNIANEXT_PE_DELAYED_IMPORTS_HPP