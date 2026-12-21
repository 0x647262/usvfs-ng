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

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "windows_sane.h"

namespace usvfs::shared
{

namespace detail
{

using RtlUpcaseUnicodeCharFn = WCHAR(NTAPI*)(WCHAR SourceCharacter);

inline RtlUpcaseUnicodeCharFn resolveRtlUpcaseUnicodeChar() noexcept
{
  static std::atomic<uintptr_t> s_Cached{0};
  uintptr_t raw = s_Cached.load(std::memory_order_acquire);
  if (raw == 0) {
    HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    FARPROC proc =
        ntdll != nullptr ? ::GetProcAddress(ntdll, "RtlUpcaseUnicodeChar") : nullptr;
    raw = proc != nullptr ? reinterpret_cast<uintptr_t>(proc) : uintptr_t{1};
    s_Cached.store(raw, std::memory_order_release);
  }
  return raw > uintptr_t{1} ? reinterpret_cast<RtlUpcaseUnicodeCharFn>(raw) : nullptr;
}

}  // namespace detail

/// NTFS-consistent Unicode uppercase folding (zero heap allocations).
/// Uses an inline ASCII fast path and delegates codepoints >= 0x80 to
/// ntdll!RtlUpcaseUnicodeChar (the kernel table used by NTFS).
inline wchar_t upcaseUnicodeChar(wchar_t ch) noexcept
{
  if (ch < 0x80) {
    return (ch >= L'a' && ch <= L'z') ? static_cast<wchar_t>(ch - 32) : ch;
  }
  if (auto fn = detail::resolveRtlUpcaseUnicodeChar()) {
    return fn(ch);
  }
  wchar_t out = ch;
  ::LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, &ch, 1, &out, 1, nullptr,
                  nullptr, 0);
  return out;
}

/// Decodes the next UTF-8 codepoint at `pos` (advancing `pos`).
/// Returns 0xFFFD on malformed byte sequences.
inline uint32_t utf8DecodeNext(const char* ptr, size_t len, size_t& pos) noexcept
{
  if (pos >= len) {
    return 0;
  }
  const unsigned char b0 = static_cast<unsigned char>(ptr[pos]);
  if (b0 < 0x80) {
    ++pos;
    return b0;
  }
  if ((b0 & 0xE0) == 0xC0) {
    if (pos + 1 < len) {
      const unsigned char b1 = static_cast<unsigned char>(ptr[pos + 1]);
      if ((b1 & 0xC0) == 0x80) {
        const uint32_t cp = ((b0 & 0x1Fu) << 6) | (b1 & 0x3Fu);
        if (cp >= 0x80) {
          pos += 2;
          return cp;
        }
      }
    }
    ++pos;
    return 0xFFFDu;
  }
  if ((b0 & 0xF0) == 0xE0) {
    if (pos + 2 < len) {
      const unsigned char b1 = static_cast<unsigned char>(ptr[pos + 1]);
      const unsigned char b2 = static_cast<unsigned char>(ptr[pos + 2]);
      if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80) {
        const uint32_t cp =
            ((b0 & 0x0Fu) << 12) | ((b1 & 0x3Fu) << 6) | (b2 & 0x3Fu);
        if (cp >= 0x800 && !(cp >= 0xD800 && cp <= 0xDFFF)) {
          pos += 3;
          return cp;
        }
      }
    }
    ++pos;
    return 0xFFFDu;
  }
  if ((b0 & 0xF8) == 0xF0) {
    if (pos + 3 < len) {
      const unsigned char b1 = static_cast<unsigned char>(ptr[pos + 1]);
      const unsigned char b2 = static_cast<unsigned char>(ptr[pos + 2]);
      const unsigned char b3 = static_cast<unsigned char>(ptr[pos + 3]);
      if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80) {
        const uint32_t cp = ((b0 & 0x07u) << 18) | ((b1 & 0x3Fu) << 12) |
                            ((b2 & 0x3Fu) << 6) | (b3 & 0x3Fu);
        if (cp >= 0x10000 && cp <= 0x10FFFF) {
          pos += 4;
          return cp;
        }
      }
    }
    ++pos;
    return 0xFFFDu;
  }
  ++pos;
  return 0xFFFDu;
}

inline uint32_t foldCodepoint(uint32_t cp) noexcept
{
  return cp <= 0xFFFFu ? static_cast<uint32_t>(
                             upcaseUnicodeChar(static_cast<wchar_t>(cp)))
                       : cp;
}

/// Fast, allocation-free NTFS-consistent case-insensitive UTF-8 comparison.
inline int utf8CompareCaseInsensitive(std::string_view lhs,
                                      std::string_view rhs) noexcept
{
  const size_t minLen = lhs.size() < rhs.size() ? lhs.size() : rhs.size();
  size_t i            = 0;
  while (i < minLen) {
    const unsigned char rawA = static_cast<unsigned char>(lhs[i]);
    const unsigned char rawB = static_cast<unsigned char>(rhs[i]);
    if (rawA >= 0x80 || rawB >= 0x80) {
      break;
    }
    const unsigned char a =
        (rawA >= 'a' && rawA <= 'z') ? static_cast<unsigned char>(rawA - 32) : rawA;
    const unsigned char b =
        (rawB >= 'a' && rawB <= 'z') ? static_cast<unsigned char>(rawB - 32) : rawB;
    if (a != b) {
      return a < b ? -1 : 1;
    }
    ++i;
  }

  if (i == minLen) {
    if (lhs.size() == rhs.size()) {
      return 0;
    }
    return lhs.size() < rhs.size() ? -1 : 1;
  }

  size_t posL = i;
  size_t posR = i;
  while (posL < lhs.size() && posR < rhs.size()) {
    const uint32_t cpL = foldCodepoint(utf8DecodeNext(lhs.data(), lhs.size(), posL));
    const uint32_t cpR = foldCodepoint(utf8DecodeNext(rhs.data(), rhs.size(), posR));
    if (cpL != cpR) {
      return cpL < cpR ? -1 : 1;
    }
  }
  if (posL == lhs.size() && posR == rhs.size()) {
    return 0;
  }
  return posL < lhs.size() ? 1 : -1;
}

inline bool utf16EqualsCaseInsensitive(std::wstring_view a, std::wstring_view b,
                                       bool treatSlashAsBackslash = false) noexcept
{
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    wchar_t ca = (treatSlashAsBackslash && a[i] == L'/') ? L'\\' : a[i];
    wchar_t cb = (treatSlashAsBackslash && b[i] == L'/') ? L'\\' : b[i];
    if (ca != cb && upcaseUnicodeChar(ca) != upcaseUnicodeChar(cb)) {
      return false;
    }
  }
  return true;
}

inline size_t utf16HashCaseInsensitive(std::wstring_view s,
                                       bool treatSlashAsBackslash = false) noexcept
{
  constexpr size_t kOffset = sizeof(size_t) >= 8
                                 ? static_cast<size_t>(14695981039346656037ULL)
                                 : static_cast<size_t>(2166136261U);
  constexpr size_t kPrime  = sizeof(size_t) >= 8
                                 ? static_cast<size_t>(1099511628211ULL)
                                 : static_cast<size_t>(16777619U);
  size_t h                 = kOffset;
  for (wchar_t ch : s) {
    if (treatSlashAsBackslash && ch == L'/') {
      ch = L'\\';
    }
    const wchar_t uc = upcaseUnicodeChar(ch);
    h ^= static_cast<size_t>(static_cast<uint16_t>(uc));
    h *= kPrime;
  }
  return h;
}

}  // namespace usvfs::shared
