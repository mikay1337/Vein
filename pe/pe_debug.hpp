#ifndef INSOMNIANEXT_PE_DEBUG_HPP
#define INSOMNIANEXT_PE_DEBUG_HPP

#include <cstdint>

#include "pe_iterator.hpp"
#include "pe_type.hpp"
#include "pe_type_compat.hpp"
#include "pe_viewer.hpp"

namespace Pe
{
  template <Arch arch, ImgType itype>
  class Debug
  {
   public:
    //
    // PDB signature:
    //
    //     PDB 2.0: "%s\\%08X%X\\%s",
    //              pdbPath,
    //              signature,
    //              age,
    //              pdbPath
    //
    //     PDB 7.0: "%s\\%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X\\%s",
    //              pdbPath,
    //              guid.Data1, guid.Data2, guid.Data3,
    //              guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3], guid.Data4[4],
    //              guid.Data4[5], guid.Data4[6], guid.Data4[7], guid.Data4[8], age, pdbPath
    //
    // https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/Object/CVDebugRecord.h

    enum class CodeViewMagic : std::uint32_t  // NOLINT
    {
          pdb70 = 'SDSR',  // RSDS
      pdb20 = '01BN',      // NB10
    };

    struct DebugInfoPdb20
    {
      CodeViewMagic magic;
      unsigned int offset;
      unsigned int signature;
      unsigned int age;
      char pdbName[1];  // NOLINT
    };

    struct DebugInfoPdb70
    {
      CodeViewMagic magic;
      PeGuid guid;
      unsigned int age;
      char pdbName[1];  // NOLINT
    };

    union DebugInfo
    {
      CodeViewMagic magic;
      DebugInfoPdb20 pdb20;
      DebugInfoPdb70 pdb70;
    };


   public:
    class DebugEntry
    {
     private:
      const typename DirDebug::Type* m_debugEntry;


       public:
        explicit DebugEntry(const typename DirDebug::Type* const debugEntry) noexcept
            : m_debugEntry(debugEntry)
        {
        }

        auto debug_entry() const noexcept -> const typename DirDebug::Type*
        {
          return m_debugEntry;
        }

        auto operator==(const DebugEntry& entry) const noexcept -> bool
        {
          return m_debugEntry == entry.m_debugEntry;
        }

        auto operator++() noexcept -> DebugEntry&
        {
          ++m_debugEntry;
          return *this;
        }
      };

    using DebugIterator = Iterator<DebugEntry>;


   private:
    const PeView<arch, itype>& m_pe;
    const DirectoryDescriptor<DirDebug> m_descriptor;


   public:
    explicit Debug(const PeView<arch, itype>& pe) noexcept
        : m_pe(pe), m_descriptor(pe.template directory<DirDebug>())
    {
    }

    [[nodiscard]] auto debug_table() const noexcept -> const DirectoryDescriptor<DirDebug>&
    {
      return m_descriptor;
    }

    [[nodiscard]] auto valid() const noexcept -> bool
    {
      return m_descriptor.valid();
    }

    auto count() const noexcept -> std::size_t
    {
      if (!valid())
      {
        return 0;
      }

      return m_descriptor.size / sizeof(typename DirDebug::Type);
    }

    auto begin() const noexcept -> DebugIterator
    {
      return DebugIterator(m_descriptor.ptr);
    }

    auto end() const noexcept -> DebugIterator
    {
      return DebugIterator(m_descriptor.ptr + count());
    }

    auto find_pdb_debug_info() const noexcept -> const DebugInfo*
    {
      for (const auto& entry : *this)
      {
        if (entry.debug_entry()->Type != K_IMAGE_DEBUG_TYPE_CODEVIEW)
        {
          continue;
        }
        std::size_t offset = entry.debug_entry()->AddressOfRawData;
        if constexpr (itype == ImgType::File)
        {
          offset = entry.debug_entry()->PointerToRawData;
        }

        const auto* const codeView =
            m_pe.template by_offset<DebugInfo>(static_cast<std::int32_t>(offset));
        if (!codeView)
        {
          continue;
        }

        switch (codeView->magic)
        {
          case CodeViewMagic::pdb20:
          case CodeViewMagic::pdb70:
          {
            return codeView;
          }
        }
      }

    return nullptr;
  }
};
}  // namespace Pe

#endif  // INSOMNIANEXT_PE_DEBUG_HPP