#ifndef INSOMNIANEXT_PE_EXPORTS_HPP
#define INSOMNIANEXT_PE_EXPORTS_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

#include "pe_iterator.hpp"
#include "pe_type.hpp"
#include "pe_type_compat.hpp"
#include "pe_viewer.hpp"

namespace Pe
{
  template <Arch arch, ImgType itype>
  class Exports
  {
   public:
    class FunctionEntry
    {
     private:
      const Exports& m_exports;
      const typename GenericTypes::ExportAddressTableEntry* const m_exportAddressTable;
      const Rva* m_name;
      const Ordinal* m_nameOrdinal;
      unsigned int m_index;

     public:
      FunctionEntry(const Exports& exports, const unsigned int index) noexcept
          : m_exports(exports),
            m_exportAddressTable(exports.tables().exportAddressTable),
            m_name(exports.tables().namePointerTable),
            m_nameOrdinal(exports.tables().nameOrdinalTable),
            m_index(index)
      {
      }

      unsigned int index() const noexcept
      {
        return m_index;
      }

      auto export_address_table_entry() const noexcept -> const
          typename GenericTypes::ExportAddressTableEntry*
      {
        return &m_exportAddressTable[m_index];
      }

      auto type() const noexcept -> ExportType
      {
        if (!valid())
        {
          return ExportType::Unknown;
        }

        return !m_exports.contains(export_address_table_entry()->forwarderString) ? ExportType::Exact
                                                                                  : ExportType::Forwarder;
      }

      auto has_name() const noexcept -> bool
      {
        return m_nameOrdinal && (m_index == *m_nameOrdinal);
      }

      auto name() const noexcept -> const char*
      {
        return has_name() ? m_exports.pe().template by_rva<const char>(*m_name) : nullptr;
      }

        auto ordinal() const noexcept -> std::uint32_t
        {
          return m_exports.ordinalBase() + m_index;
        }

      template <typename T = void>
      auto address() const noexcept -> T*
      {
        if (type() != ExportType::Exact)
        {
          return nullptr;
        }

        return m_exports.pe().template by_rva<T>(export_address_table_entry()->address);
      }

      auto forwarder() const noexcept -> const char*
      {
        if (type() != ExportType::Forwarder)
        {
          return nullptr;
        }

        return m_exports.pe().template by_rva<char>(export_address_table_entry()->forwarderString);
      }

        auto valid() const noexcept -> bool
        {
          return m_index < m_exports.count();
        }

      auto operator==(const FunctionEntry& entry) const noexcept -> bool
      {
        return index() == entry.index();
      }

        auto operator++() noexcept -> FunctionEntry&
        {
          if (has_name())
          {
            ++m_name;
            ++m_nameOrdinal;
          }
          ++m_index;
          return *this;
        }
      };

    using FunctionIterator = Iterator<FunctionEntry>;

   public:
    struct Tables
    {
      const typename GenericTypes::ExportAddressTableEntry* exportAddressTable = nullptr;
      const Rva* namePointerTable = nullptr;
      const Ordinal* nameOrdinalTable = nullptr;
    };

    class Export
    {
     private:
      union
      {
        const void* address;
        const char* forwarderName;
      } m_ptr{};
      unsigned int m_ordinal{};
      ExportType m_type{ExportType::Unknown};


   public:
    Export() noexcept : m_ptr{}, m_ordinal(0), m_type(ExportType::Unknown) {}

    Export(const void* const addressOrForwarderName, const unsigned int ordinal,
           const ExportType type) noexcept
        : m_ptr{addressOrForwarderName}, m_ordinal(ordinal), m_type(type)
    {
    }

    auto address() const noexcept -> const void*
    {
      return (m_type == ExportType::Exact) ? m_ptr.address : nullptr;
    }

      auto forwarder() const noexcept -> const char*
      {
        return (m_type == ExportType::Forwarder) ? m_ptr.forwarderName : nullptr;
      }

      auto ordinal() const noexcept -> std::size_t
      {
        return m_ordinal;
      }

      auto type() const noexcept -> ExportType
      {
        return m_type;
      }
    };


   private:
    const PeView<arch, itype>& m_pe;
    const typename GenericTypes::ImgDataDir* m_directory;
    const typename DirExports::Type* const m_descriptor;
    const Tables m_tables;


   public:
    explicit Exports(const PeView<arch, itype>& pe) noexcept
        : m_pe(pe),
          m_directory(pe.directory(DirExports::k_id)),
          m_descriptor(m_directory != nullptr
                           ? pe.template by_rva<typename DirExports::Type>(m_directory->VirtualAddress)
                           : nullptr),
          m_tables(m_descriptor != nullptr
                       ? Tables{pe.template by_rva<typename GenericTypes::ExportAddressTableEntry>(
                                    m_descriptor->AddressOfFunctions),
                                pe.template by_rva<Rva>(m_descriptor->AddressOfNames),
                                pe.template by_rva<Ordinal>(m_descriptor->AddressOfNameOrdinals)}
                       : Tables{})
    {
    }

    auto pe() const noexcept -> const PeView<arch, itype>&
    {
      return m_pe;
    }

  auto directory_rva() const noexcept -> Rva
  {
    return m_directory ? m_directory->VirtualAddress : 0;
  }

  auto directory_size() const noexcept -> Rva
  {
    return m_directory ? m_directory->Size : 0;
  }

  auto tables() const noexcept -> const Tables&
  {
    return m_tables;
  }

  auto contains(const Rva rva) const noexcept -> bool
  {
    return (rva >= directory_rva()) && (rva < (directory_rva() + directory_size()));
  }

  auto descriptor() const noexcept -> const typename DirExports::Type*
  {
    return m_descriptor;
  }

  auto valid() const noexcept -> bool
  {
    return descriptor() != nullptr;
  }

  auto count() const noexcept -> std::size_t
  {
    return valid() ? descriptor()->NumberOfFunctions : 0;
  }

  auto module_name() const noexcept -> const char*
  {
    if (!valid())
    {
      return nullptr;
    }
    const Rva rva = descriptor()->Name;
    return m_pe.template by_rva<char>(rva);
  }

  unsigned int ordinalBase() const noexcept
  {
    return valid() ? descriptor()->Base : 0;
  }

  FunctionIterator begin() const noexcept
  {
    return FunctionIterator(*this, 0);
  }

  FunctionIterator end() const noexcept
  {
    return FunctionIterator(*this, count());
  }

  auto find(std::string_view func_name) const noexcept -> Export
  {
    if (func_name.empty() || !valid() || !m_tables.namePointerTable || !m_tables.nameOrdinalTable ||
        !m_tables.exportAddressTable)
    {
      return {};
    }

    const auto strByRva = [this](const Rva rva) -> const char* { return m_pe.template by_rva<char>(rva); };

    // [left, right):
    unsigned int left = 0;
    unsigned int right = m_descriptor->NumberOfNames;

    while (left < right)
    {
      unsigned int pos = (left + right) / 2;
      const char* namePtr = strByRva(m_tables.namePointerTable[pos]);
      if (!namePtr)
      {
        break;
      }
      const int cmpRes = (namePtr[0] == '\0' || func_name.empty())
                             ? (namePtr[0] == '\0' && !func_name.empty() ? 1 : (namePtr[0] == '\0' ? 0 : -1))
                             : std::strncmp(namePtr, func_name.data(), func_name.size() + 1);
      if (cmpRes > 0)
      {
        right = pos;
      }
      else if (cmpRes < 0)
      {
        left = pos + 1;
      }
      else
      {
        left = pos;
        break;
      }
    }

      if (left >= right || left >= m_descriptor->NumberOfNames)
      {
        return {};
      }

      const Ordinal unbiasedOrdinal = m_tables.nameOrdinalTable[left];
      if (unbiasedOrdinal >= m_descriptor->NumberOfFunctions)
      {
        return {};
      }

      const auto& exportEntry = m_tables.exportAddressTable[unbiasedOrdinal];
      if (!contains(exportEntry.address))
      {
        return Export(m_pe.template by_rva<void>(exportEntry.address), unbiasedOrdinal + ordinalBase(),
                      ExportType::Exact);
      }
      return Export(m_pe.template by_rva<void>(exportEntry.forwarderString), unbiasedOrdinal + ordinalBase(),
                    ExportType::Forwarder);
    }

    auto find(const unsigned int ordinal) const noexcept -> Export
    {
      if (!valid() || !m_tables.exportAddressTable)
      {
        return {};
      }

      const unsigned int base = ordinalBase();
      if (ordinal < base)
      {
        return {};
      }

      const unsigned int unbiasedOrdinal = ordinal - base;
      if (unbiasedOrdinal >= m_descriptor->NumberOfFunctions)
      {
        return {};
      }

  const auto& exportEntry = m_tables.exportAddressTable[unbiasedOrdinal];
  if (!contains(exportEntry.address))
  {
    return Export(m_pe.template by_rva<void>(exportEntry.address), unbiasedOrdinal + base, ExportType::Exact);
  }
  return Export(m_pe.template by_rva<void>(exportEntry.forwarderString), unbiasedOrdinal + base,
                ExportType::Forwarder);
}
}
;
}  // namespace Pe

#endif  // INSOMNIANEXT_PE_EXPORTS_HPP