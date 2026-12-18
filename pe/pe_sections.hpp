#pragma once

#include <span>

#include "pe_type.hpp"

namespace Pe
{
  using Sections = std::span<const typename GenericTypes::SecHeader>;
  // class Sections
  // {
  //    public:
  //     class Iterator
  //     {
  //        private:
  //         const Sections& m_owner;
  //         unsigned int m_pos;

  //        public:
  //         Iterator(const Sections& owner, const unsigned int pos) noexcept : m_owner(owner), m_pos(pos)
  //         {
  //             m_pos = std::min(m_pos, m_owner.count());
  //         }

  //         Iterator& operator++() noexcept
  //         {
  //             if (m_pos < m_owner.count())
  //             {
  //                 ++m_pos;
  //             }

  //             return *this;
  //         }

  //         Iterator operator++(int) noexcept
  //         {
  //             const auto it = *this;
  //             ++(*this);
  //             return it;
  //         }

  //         bool operator==(const Iterator& it) const noexcept
  //         {
  //             return m_pos == it.m_pos;
  //         }

  //         bool operator!=(const Iterator& it) const noexcept
  //         {
  //             return !operator==(it);
  //         }

  //         const typename GenericTypes::SecHeader& operator*() const noexcept
  //         {
  //             return *operator->();
  //         }

  //         const typename GenericTypes::SecHeader* operator->() const noexcept
  //         {
  //             return &m_owner.sections()[m_pos];
  //         }
  //     };

  //    private:
  //     const typename GenericTypes::SecHeader* const m_sections;
  //     const unsigned int m_count;

  //    public:
  //     Sections(const typename GenericTypes::SecHeader* const sections, const unsigned int count) noexcept
  //         : m_sections(sections), m_count(count)
  //     {
  //     }

  //     const typename GenericTypes::SecHeader* sections() const noexcept
  //     {
  //         return m_sections;
  //     }

  //     bool valid() const noexcept
  //     {
  //         return m_sections != nullptr;
  //     }

  //     bool empty() const noexcept
  //     {
  //         return !valid() || !m_count;
  //     }

  //     unsigned int count() const noexcept
  //     {
  //         return m_count;
  //     }

  //     Iterator begin() const noexcept
  //     {
  //         return Iterator(*this, 0);
  //     }

  //     Iterator end() const noexcept
  //     {
  //         return Iterator(*this, m_count);
  //     }
  // };
}  // namespace Pe