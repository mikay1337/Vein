#ifndef INSOMNIANEXT_PE_BOUND_IMPORTS_HPP
#define INSOMNIANEXT_PE_BOUND_IMPORTS_HPP

#include <cstdint>

#include "pe_iterator.hpp"
#include "pe_type.hpp"
#include "pe_viewer.hpp"

namespace Pe
{
  template <Arch arch, ImgType itype>
  class BoundImports
  {
   public:
    class ModuleEntry;

    class ForwarderEntry
    {

     private:
      const ModuleEntry& m_lib;
      std::uint32_t m_index;


       public:
        ForwarderEntry(const ModuleEntry& lib, const std::uint32_t index) noexcept
            : m_lib(lib), m_index(index)
        {
        }

        auto lib() const noexcept -> const ModuleEntry&
        {
          return m_lib;
        }

        auto index() const noexcept -> std::uint32_t
        {
          return m_index;
        }

        auto descriptor() const noexcept -> const typename GenericTypes::BoundForwarderRef*
        {
          return &m_lib.forwarders()[m_index];
        }

        auto valid() const noexcept -> bool
        {
          return descriptor()->OffsetModuleName != 0;
        }

        [[nodiscard]] auto module_name() const noexcept -> const char*
        {
          return reinterpret_cast<const char*>(m_lib.directoryBase()) + descriptor()->OffsetModuleName;
        }

        [[nodiscard]] auto timestamp() const noexcept -> std::uint32_t
        {
          return descriptor()->TimeDateStamp;
        }

        [[nodiscard]] auto operator==([[maybe_unused]] const ForwarderEntry& entry) const noexcept -> bool
        {
          return index() == entry.index();
        }

        auto operator++() noexcept -> ForwarderEntry&
        {
          ++m_index;
          return *this;
        }
      };

    using ForwarderIterator = Iterator<ForwarderEntry>;

    class ModuleEntry
    {
     private:
      const typename DirBoundImports::Type* const m_directoryBase;
      const typename DirBoundImports::Type* m_descriptor;


       public:
        explicit ModuleEntry(const typename DirBoundImports::Type* const descriptor) noexcept
            : m_directoryBase(descriptor), m_descriptor(descriptor)
        {
        }

        auto directoryBase() const noexcept -> const typename DirBoundImports::Type*
        {
          return m_directoryBase;
        }

        auto descriptor() const noexcept -> const typename DirBoundImports::Type*
        {
          return m_descriptor;
        }

        [[nodiscard]] auto valid() const noexcept -> bool
        {
          return m_descriptor != nullptr && m_descriptor->OffsetModuleName != 0;
        }

        [[nodiscard]] auto empty() const noexcept -> bool
        {
          return !valid() || !forwarders_count();
        }

        auto module_name() const noexcept -> const char*
        {
          const auto offset = descriptor()->OffsetModuleName;
          if (!offset)
          {
            return nullptr;
          }

            return reinterpret_cast<const char*>(m_directoryBase) + offset;
          }

        auto forwarders_count() const noexcept -> std::uint16_t
        {
          if (empty())
          {
            return 0;
          }

            return descriptor()->NumberOfModuleForwarderRefs;
          }

        auto forwarders() const noexcept -> const typename GenericTypes::BoundForwarderRef*
        {
          if (empty())
          {
            return nullptr;
          }

            return reinterpret_cast<const typename GenericTypes::BoundForwarderRef*>(descriptor() + 1);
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
          m_descriptor = reinterpret_cast<const typename DirBoundImports::Type*>(
              reinterpret_cast<const unsigned char*>(forwarders()) +
              (forwarders_count() * sizeof(typename GenericTypes::BoundForwarderRef)));
          return *this;
        }

        auto begin() const noexcept -> ForwarderIterator
        {
          return ForwarderIterator(*this, 0);
        }

        auto end() const noexcept -> typename ForwarderIterator::TheEnd
        {
          return ForwarderIterator(*this, forwarders_count());
        }
      };

    using ModuleIterator = Iterator<ModuleEntry>;


   private:
    const PeView<arch, itype>& m_pe;


   public:
    explicit BoundImports(const PeView<arch, itype>& pe) noexcept : m_pe(pe) {}

    auto pe() const noexcept -> const PeView<arch, itype>&
    {
      return m_pe;
    }

    [[nodiscard]] auto descriptor() const noexcept -> DirectoryDescriptor<DirBoundImports>
    {
      return m_pe.template directory<DirBoundImports>();
    }

    [[nodiscard]] auto valid() const noexcept -> bool
    {
      return descriptor().valid();
    }

    [[nodiscard]] auto empty() const noexcept -> bool
    {
      return !valid() || !descriptor().ptr->OffsetModuleName;
    }

    auto begin() const noexcept -> ModuleIterator
    {
      return ModuleIterator(descriptor().ptr);
    }

  auto end() const noexcept -> typename ModuleIterator::TheEnd
  {
    return {};
  }
};
}  // namespace Pe

#endif  // INSOMNIANEXT_PE_BOUND_IMPORTS_HPP