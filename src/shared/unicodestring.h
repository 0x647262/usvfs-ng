/*
Userspace Virtual Filesystem

Copyright (C) 2015 Sebastian Herbord. All rights reserved.

This file is part of usvfs.

usvfs is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

usvfs is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with usvfs. If not, see <http://www.gnu.org/licenses/>.
*/
#pragma once

#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "ntdll_declarations.h"
#include "windows_sane.h"

#include "formatters.h"

namespace usvfs
{

/**
 * @brief C++ wrapper for the windows UNICODE_STRING structure with inline SSO
 *        (zero heap allocation for typical Windows paths < 260 wchars).
 */
class UnicodeString
{
public:
  static constexpr size_t kInlineCapacity = 260;

  UnicodeString() noexcept { resetEmpty(); }

  UnicodeString(const UnicodeString& other) { copyFrom(other); }

  UnicodeString(UnicodeString&& other) noexcept { moveFrom(std::move(other)); }

  UnicodeString(const std::wstring& string);
  UnicodeString(LPCWSTR string, size_t length = std::string::npos);

  UnicodeString& operator=(const std::wstring& string);

  UnicodeString& operator=(const UnicodeString& other)
  {
    if (this != &other) {
      copyFrom(other);
    }
    return *this;
  }

  UnicodeString& operator=(UnicodeString&& other) noexcept
  {
    if (this != &other) {
      moveFrom(std::move(other));
    }
    return *this;
  }

  /**
   * @brief convert to a WinNt Api-style unicode string. This is only valid as long
   *        as the string isn't modified
   */
  explicit operator PUNICODE_STRING() noexcept { return &m_Data; }

  /**
   * @brief convert to a Win32 Api-style unicode string. This is only valid as long
   *        as the string isn't modified
   */
  explicit operator LPCWSTR() const noexcept { return m_Data.Buffer; }

  /**
   * @return length of the string in 16-bit words (not including zero termination)
   */
  size_t size() const noexcept { return m_Size; }

  bool empty() const noexcept { return m_Size == 0; }

  std::wstring_view view() const noexcept { return {m_Data.Buffer, m_Size}; }

  wchar_t operator[](size_t pos) const noexcept { return data()[pos]; }

  UnicodeString& appendPath(PUNICODE_STRING path);

private:
  friend struct ::std::formatter<UnicodeString, char>;

  bool usingHeap() const noexcept { return !m_Heap.empty(); }
  wchar_t* data() noexcept { return usingHeap() ? m_Heap.data() : m_Inline; }
  const wchar_t* data() const noexcept
  {
    return usingHeap() ? m_Heap.data() : m_Inline;
  }
  size_t capacity() const noexcept
  {
    return usingHeap() ? m_Heap.capacity() : kInlineCapacity;
  }

  void resetEmpty() noexcept;
  void assignChars(const wchar_t* src, size_t length);
  void copyFrom(const UnicodeString& other);
  void moveFrom(UnicodeString&& other) noexcept;
  void update() noexcept;

  UNICODE_STRING m_Data{};
  size_t m_Size{0};
  // Intentionally uninitialized: every ctor/reset sets m_Inline[0] = L'\0'
  // (avoids a 520-byte memset on every hot hook call).
  wchar_t m_Inline[kInlineCapacity];
  std::vector<wchar_t> m_Heap;
};

}  // namespace usvfs

template <>
struct std::formatter<usvfs::UnicodeString, char>
    : std::formatter<PCUNICODE_STRING, char>
{
  template <class FmtContext>
  FmtContext::iterator format(const usvfs::UnicodeString& v, FmtContext& ctx) const
  {
    if (v.size() == 0) {
      return std::format_to(ctx.out(), "<empty string>");
    } else {
      return std::formatter<PCUNICODE_STRING, char>::format(&v.m_Data, ctx);
    }
  }
};
