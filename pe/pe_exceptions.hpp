#ifndef INSOMNIANEXT_PE_EXCEPTIONS_HPP
#define INSOMNIANEXT_PE_EXCEPTIONS_HPP

#include "pe_iterator.hpp"
#include "pe_type.hpp"
#include "pe_viewer.hpp"

namespace Pe
{
  template <Arch arch, ImgType itype>
  class Exceptions
  {
   public:
    class RuntimeFunctionEntry
    {
     private:
      const typename DirExceptions::Type* m_runtimeFunction;

     public:
      explicit RuntimeFunctionEntry(const typename DirExceptions::Type* runtimeFunction) noexcept
          : m_runtimeFunction(runtimeFunction)
      {
      }

      auto runtimeFunction() const noexcept -> const typename DirExceptions::Type*
      {
        return m_runtimeFunction;
      }

      [[nodiscard]] auto valid() const noexcept -> bool
      {
        return m_runtimeFunction != nullptr && m_runtimeFunction->BeginAddress != 0;
      }

      auto operator==(const RuntimeFunctionEntry& entry) const noexcept -> bool
      {
        return runtimeFunction() == entry.runtimeFunction();
      }

      auto operator++() noexcept -> RuntimeFunctionEntry&
      {
        ++m_runtimeFunction;
        return *this;
      }
    };

    using RuntimeFunctionIterator = Iterator<RuntimeFunctionEntry>;

   private:
    const DirectoryDescriptor<DirExceptions> m_descriptor;

   public:
    explicit Exceptions(const PeView<arch, itype>& pe) noexcept
        : m_descriptor(pe.template directory<DirExceptions>())
    {
    }

    auto descriptor() const noexcept -> const DirectoryDescriptor<DirExceptions>&
    {
      return m_descriptor;
    }

    [[nodiscard]] auto valid() const noexcept -> bool
    {
      return m_descriptor.valid();
    }

    [[nodiscard]] auto begin() const noexcept -> RuntimeFunctionIterator
    {
      if (!valid())
        return RuntimeFunctionIterator(nullptr);
      return RuntimeFunctionIterator(m_descriptor.ptr);
    }

    [[nodiscard]] auto end() const noexcept -> RuntimeFunctionIterator
    {
      if (!valid())
        return RuntimeFunctionIterator(nullptr);
      return RuntimeFunctionIterator(reinterpret_cast<const typename DirExceptions::Type*>(
          reinterpret_cast<const unsigned char*>(m_descriptor.ptr) + m_descriptor.size));
    }
  };
}  // namespace Pe

#endif  // INSOMNIANEXT_PE_EXCEPTIONS_HPP