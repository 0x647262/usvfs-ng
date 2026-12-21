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
#include "unicodestring.h"

namespace usvfs
{

UnicodeString::UnicodeString(LPCWSTR string, size_t length)
{
  if (string == nullptr) {
    resetEmpty();
    return;
  }
  if (length == std::string::npos) {
    length = wcslen(string);
  }
  assignChars(string, length);
}

UnicodeString::UnicodeString(const std::wstring& string)
{
  assignChars(string.data(), string.length());
}

UnicodeString& UnicodeString::operator=(const std::wstring& string)
{
  assignChars(string.data(), string.length());
  return *this;
}

UnicodeString& UnicodeString::appendPath(PUNICODE_STRING path)
{
  if (path == nullptr || path->Buffer == nullptr || path->Length == 0) {
    return *this;
  }

  const size_t addLen  = path->Length / sizeof(WCHAR);
  const size_t oldLen  = m_Size;
  const bool needSlash = (oldLen > 0);
  const size_t newLen  = oldLen + (needSlash ? 1 : 0) + addLen;

  if (newLen + 1 <= kInlineCapacity && !usingHeap()) {
    size_t appendAt = oldLen;
    if (needSlash) {
      m_Inline[appendAt++] = L'\\';
    }
    std::memcpy(&m_Inline[appendAt], path->Buffer, addLen * sizeof(WCHAR));
    m_Inline[newLen] = L'\0';
    m_Size           = newLen;
  } else {
    if (!usingHeap()) {
      m_Heap.resize(newLen + 1);
      if (oldLen > 0) {
        std::memcpy(m_Heap.data(), m_Inline, oldLen * sizeof(WCHAR));
      }
    } else {
      m_Heap.resize(newLen + 1);
    }
    size_t appendAt = oldLen;
    if (needSlash) {
      m_Heap[appendAt++] = L'\\';
    }
    std::memcpy(&m_Heap[appendAt], path->Buffer, addLen * sizeof(WCHAR));
    m_Heap[newLen] = L'\0';
    m_Size         = newLen;
  }

  update();
  return *this;
}

void UnicodeString::resetEmpty() noexcept
{
  m_Heap.clear();
  m_Size      = 0;
  m_Inline[0] = L'\0';
  update();
}

void UnicodeString::assignChars(const wchar_t* src, size_t length)
{
  if (length + 1 <= kInlineCapacity) {
    m_Heap.clear();
    if (length > 0 && src != nullptr) {
      std::memcpy(m_Inline, src, length * sizeof(WCHAR));
    }
    m_Inline[length] = L'\0';
  } else {
    m_Heap.resize(length + 1);
    if (length > 0 && src != nullptr) {
      std::memcpy(m_Heap.data(), src, length * sizeof(WCHAR));
    }
    m_Heap[length] = L'\0';
  }
  m_Size = length;
  update();
}

void UnicodeString::copyFrom(const UnicodeString& other)
{
  if (other.usingHeap()) {
    m_Heap = other.m_Heap;
    m_Size = other.m_Size;
  } else {
    m_Heap.clear();
    m_Size = other.m_Size;
    if (m_Size > 0) {
      std::memcpy(m_Inline, other.m_Inline, m_Size * sizeof(WCHAR));
    }
    m_Inline[m_Size] = L'\0';
  }
  update();
}

void UnicodeString::moveFrom(UnicodeString&& other) noexcept
{
  if (other.usingHeap()) {
    m_Heap = std::move(other.m_Heap);
    m_Size = other.m_Size;
    other.resetEmpty();
  } else {
    m_Heap.clear();
    m_Size = other.m_Size;
    if (m_Size > 0) {
      std::memcpy(m_Inline, other.m_Inline, m_Size * sizeof(WCHAR));
    }
    m_Inline[m_Size] = L'\0';
    other.resetEmpty();
  }
  update();
}

void UnicodeString::update() noexcept
{
  // Cap Length / MaximumLength to 0xFFFE (largest even USHORT byte count) to
  // avoid silent integer truncation on paths > 32767 UTF-16 code units.
  constexpr size_t kMaxNtByteLen = 0xFFFEu;
  const size_t byteLen           = m_Size * sizeof(WCHAR);
  const size_t maxByteLen        = capacity() * sizeof(WCHAR);
  m_Data.Length        = static_cast<USHORT>(byteLen < kMaxNtByteLen ? byteLen : kMaxNtByteLen);
  m_Data.MaximumLength =
      static_cast<USHORT>(maxByteLen < kMaxNtByteLen ? maxByteLen : kMaxNtByteLen);
  m_Data.Buffer = data();
}

}  // namespace usvfs
