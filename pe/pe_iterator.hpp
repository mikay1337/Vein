#ifndef INSOMNIANEXT_PE_ITERATOR_HPP
#define INSOMNIANEXT_PE_ITERATOR_HPP

#include <utility>

namespace Pe
{
  template <typename Object>
  class Iterator
  {
   public:
    struct TheEnd
    {
    };

   private:
    Object m_object;

   public:
    template <typename... Args>
    Iterator(Args&&... args) noexcept : m_object(std::forward<Args>(args)...)
    {
    }

    explicit Iterator(const Object& obj) noexcept : m_object(obj) {}

    bool operator==(const Iterator& it) const noexcept
    {
      return m_object == it.m_object;
    }

    bool operator==([[maybe_unused]] TheEnd end) const noexcept
    {
      return m_object == TheEnd{};
    }

    bool operator!=(const Iterator& it) const noexcept
    {
      return !operator==(it);
    }

    bool operator!=([[maybe_unused]] TheEnd end) const noexcept
    {
      return !operator==(TheEnd{});
    }

    Iterator& operator++() noexcept
    {
      ++m_object;
      return *this;
    }

    Iterator operator++(int) noexcept
    {
      const auto prev = *this;
      ++(*this);
      return prev;
    }

    const Object& operator*() const noexcept
    {
      return m_object;
    }

    Object& operator*() noexcept
    {
      return m_object;
    }

    const Object* operator->() const noexcept
    {
      return &m_object;
    }

    Object* operator->() noexcept
    {
      return &m_object;
    }
  };

}  // namespace Pe

#endif  // INSOMNIANEXT_PE_ITERATOR_HPP