#ifndef INSOMNIANEXT_PE_TLS_HPP
#define INSOMNIANEXT_PE_TLS_HPP

#include "pe_iterator.hpp"
#include "pe_type.hpp"
#include "pe_type_compat.hpp"
#include "pe_viewer.hpp"
namespace Pe
{

  template <Arch arch, ImgType itype>
  class Tls
  {
   public:
    class CallbackEntry
    {

       private:
        const Tls& m_tls;
        const typename GenericTypes::FnImageTlsCallback* m_callbackPointer;


       public:
        explicit CallbackEntry(const Tls& tls,
                               const typename GenericTypes::FnImageTlsCallback* const callbacks)
            : m_tls(tls), m_callbackPointer(callbacks)
        {
        }

        [[nodiscard]] auto callback() const noexcept -> typename GenericTypes::FnImageTlsCallback
        {
          const Rva rva =
              static_cast<Rva>(static_cast<unsigned long long>(reinterpret_cast<size_t>(*m_callbackPointer)) -
                               m_tls.pe().imageBase());
          return reinterpret_cast<typename GenericTypes::FnImageTlsCallback>(
              m_tls.pe().template by_rva<void>(rva));
        }

        auto operator==(const CallbackEntry& entry) const noexcept -> bool
        {
          return m_callbackPointer == entry.m_callbackPointer;
        }

        auto operator==([[maybe_unused]] typename Iterator<CallbackEntry>::TheEnd end) const noexcept -> bool
        {
          return m_callbackPointer == nullptr || *m_callbackPointer == nullptr;
        }

      auto operator++() noexcept -> CallbackEntry&
      {
        ++m_callbackPointer;
        return *this;
      }
    };

    using CallbackIterator = Iterator<CallbackEntry>;


   private:
    const PeView<arch, itype>& m_pe;
    const DirectoryDescriptor<DirTls<arch>> m_directory;


   public:
    explicit Tls(const PeView<arch, itype>& pe) noexcept
        : m_pe(pe), m_directory(pe.template directory<DirTls<arch>>())
    {
    }

    [[nodiscard]] auto valid() const noexcept -> bool
    {
      return m_directory.valid();
    }

    auto pe() const noexcept -> const PeView<arch, itype>&
    {
      return m_pe;
    }

    [[nodiscard]] auto descriptor() const noexcept -> DirectoryDescriptor<DirTls<arch>>
    {
      return m_directory;
    }

      [[nodiscard]] auto callbacks() const noexcept -> const typename GenericTypes::FnImageTlsCallback*
      {
        if (!valid())
        {
          return nullptr;
        }

        if constexpr (itype == ImgType::File)
        {
          return m_pe.template by_rva<typename GenericTypes::FnImageTlsCallback>(
              static_cast<Rva>(m_directory.ptr->AddressOfCallBacks - m_pe.imageBase()));
        }

        return reinterpret_cast<typename GenericTypes::FnImageTlsCallback*>(
            m_directory.ptr->AddressOfCallBacks);
      }

    auto begin() const noexcept -> CallbackIterator
    {
      return CallbackIterator(*this, callbacks());
    }

  auto end() const noexcept -> typename CallbackIterator::TheEnd
  {
    return {};
  }
};
}  // namespace Pe

#endif  // INSOMNIANEXT_PE_TLS_HPP