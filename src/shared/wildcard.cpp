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
#include "wildcard.h"
#include "unicode_case.h"
#include "windows_sane.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

namespace
{

using usvfs::shared::foldCodepoint;
using usvfs::shared::upcaseUnicodeChar;
using usvfs::shared::utf8DecodeNext;

constexpr char asciiToUpper(char c) noexcept
{
  return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c;
}

constexpr bool isDirSeparator(char c) noexcept
{
  return c == '\\' || c == '/';
}

constexpr bool isDirSeparator(uint32_t cp) noexcept
{
  return cp == '\\' || cp == '/';
}

template <typename CharT>
constexpr std::basic_string_view<CharT>
stripLeadingDots(std::basic_string_view<CharT> s) noexcept
{
  while (!s.empty() && s.front() == static_cast<CharT>('.')) {
    s.remove_prefix(1);
  }
  return s;
}

template <typename CharT>
constexpr bool endsWithDotStar(std::basic_string_view<CharT> pat) noexcept
{
  if (pat.size() <= 2) {
    return false;
  }
  const CharT prev = pat[pat.size() - 2];
  const CharT last = pat[pat.size() - 1];
  return (prev == static_cast<CharT>('.') &&
          (last == static_cast<CharT>('*') || last == static_cast<CharT>('<'))) ||
         (prev == static_cast<CharT>('"') && last == static_cast<CharT>('<'));
}

template <typename CharT>
bool needsDosOrUnicodeMatcher(std::basic_string_view<CharT> str,
                              std::basic_string_view<CharT> pat) noexcept
{
  for (CharT c : str) {
    if (static_cast<std::make_unsigned_t<CharT>>(c) >= 0x80) {
      return true;
    }
  }
  for (CharT c : pat) {
    if (static_cast<std::make_unsigned_t<CharT>>(c) >= 0x80 ||
        c == static_cast<CharT>('<') || c == static_cast<CharT>('>') ||
        c == static_cast<CharT>('"')) {
      return true;
    }
  }
  return false;
}

void decodeCodepoints(std::string_view sv, std::vector<uint32_t>& cps,
                      std::vector<size_t>* byteOffsets = nullptr)
{
  cps.clear();
  if (byteOffsets != nullptr) {
    byteOffsets->clear();
  }
  size_t pos = 0;
  while (pos < sv.size()) {
    if (byteOffsets != nullptr) {
      byteOffsets->push_back(pos);
    }
    cps.push_back(utf8DecodeNext(sv.data(), sv.size(), pos));
  }
  if (byteOffsets != nullptr) {
    byteOffsets->push_back(sv.size());
  }
}

void decodeCodepoints(std::wstring_view sv, std::vector<uint32_t>& cps,
                      std::vector<size_t>* byteOffsets = nullptr)
{
  cps.clear();
  if (byteOffsets != nullptr) {
    byteOffsets->clear();
  }
  for (size_t i = 0; i < sv.size(); ++i) {
    if (byteOffsets != nullptr) {
      byteOffsets->push_back(i);
    }
    cps.push_back(static_cast<uint16_t>(sv[i]));
  }
  if (byteOffsets != nullptr) {
    byteOffsets->push_back(sv.size());
  }
}

// Fast iterative two-pointer matcher for pure ASCII patterns using only '*' and '?'.
template <typename CharT, bool StopOnSep>
std::basic_string_view<CharT>
asciiPartialMatch(std::basic_string_view<CharT> str,
                  std::basic_string_view<CharT> pat) noexcept
{
  constexpr CharT kQMark = static_cast<CharT>('?');
  constexpr CharT kStar  = static_cast<CharT>('*');
  constexpr size_t kNpos = std::basic_string_view<CharT>::npos;

  size_t s        = 0;
  size_t p        = 0;
  size_t starIdx  = kNpos;
  size_t matchIdx = 0;

  while (s < str.size()) {
    const bool isSep = StopOnSep && isDirSeparator(static_cast<uint32_t>(str[s]));
    if (p < pat.size() &&
        ((pat[p] == kQMark && !isSep) || asciiToUpper(static_cast<char>(str[s])) ==
                                             asciiToUpper(static_cast<char>(pat[p])))) {
      ++s;
      ++p;
    } else if (p < pat.size() && pat[p] == kStar) {
      starIdx  = p++;
      matchIdx = s;
    } else if (starIdx != kNpos &&
               !(StopOnSep && isDirSeparator(static_cast<uint32_t>(str[matchIdx])))) {
      p = starIdx + 1;
      s = ++matchIdx;
    } else {
      return {};
    }
  }

  while (p < pat.size() && pat[p] == kStar) {
    ++p;
  }

  return pat.substr(p);
}

// Polynomial-time O(N*M) NFA DP implementing MS-FSA FsRtlIsNameInExpression DOS
// wildcards ('*', '?', '<', '>', '"') and NTFS-consistent RtlUpcaseUnicodeChar
// folding. Returns unconsumed remainder of `pat` (empty view on full match),
// or default view (data() == nullptr) on mismatch.
template <typename CharT, bool StopOnSep>
std::basic_string_view<CharT> ntfsDosPartialMatch(std::basic_string_view<CharT> str,
                                                  std::basic_string_view<CharT> pat)
{
  std::vector<uint32_t> sCps;
  std::vector<uint32_t> pCps;
  std::vector<size_t> pOffsets;
  sCps.reserve(str.size());
  pCps.reserve(pat.size());
  pOffsets.reserve(pat.size() + 1);

  decodeCodepoints(str, sCps);
  decodeCodepoints(pat, pCps, &pOffsets);

  const size_t n = sCps.size();
  const size_t m = pCps.size();

  size_t lastDot = std::wstring_view::npos;
  for (size_t i = n; i > 0; --i) {
    if (sCps[i - 1] == '.') {
      lastDot = i - 1;
      break;
    }
  }

  std::array<uint8_t, 256> stackCurr{};
  std::array<uint8_t, 256> stackNext{};
  std::vector<uint8_t> heapCurr;
  std::vector<uint8_t> heapNext;

  uint8_t* curr = stackCurr.data();
  uint8_t* next = stackNext.data();
  if (m + 1 > stackCurr.size()) {
    heapCurr.assign(m + 1, 0);
    heapNext.assign(m + 1, 0);
    curr = heapCurr.data();
    next = heapNext.data();
  }

  curr[0] = 1;
  for (size_t s = 0; s <= n; ++s) {
    // Epsilon closure for '*', '<', '"' (at EOS), '>' (at '.' or EOS).
    bool anyActive = false;
    for (size_t p = 0; p < m; ++p) {
      if (!curr[p]) {
        continue;
      }
      anyActive         = true;
      const uint32_t pc = pCps[p];
      if (pc == '*' || pc == '<' || (pc == '"' && s == n) ||
          (pc == '>' && (s == n || sCps[s] == '.'))) {
        curr[p + 1] = 1;
      }
    }
    if (curr[m]) {
      anyActive = true;
    }
    if (!anyActive) {
      return {};
    }

    if (s == n) {
      if (curr[m]) {
        return pat.substr(pat.size());
      }
      for (size_t p = m; p > 0; --p) {
        if (curr[p - 1]) {
          return pat.substr(pOffsets[p - 1]);
        }
      }
      return {};
    }

    std::fill_n(next, m + 1, uint8_t{0});
    const uint32_t sc = sCps[s];
    const bool isSep  = StopOnSep && isDirSeparator(sc);

    for (size_t p = 0; p < m; ++p) {
      if (!curr[p]) {
        continue;
      }
      const uint32_t pc = pCps[p];
      if (pc == '*') {
        if (!isSep) {
          next[p] = 1;
        }
      } else if (pc == '<') {
        if (!isSep) {
          const bool isLastDot = (sc == '.' && s == lastDot);
          const bool nextStopsOnDot =
              (p + 1 < m) &&
              (pCps[p + 1] == '.' || pCps[p + 1] == '"' || pCps[p + 1] == '>');
          if (!(isLastDot && nextStopsOnDot)) {
            next[p] = 1;
          }
        }
      } else if (pc == '?') {
        if (!isSep) {
          next[p + 1] = 1;
        }
      } else if (pc == '>') {
        if (!isSep && sc != '.') {
          next[p + 1] = 1;
        }
      } else if (pc == '"') {
        if (sc == '.') {
          next[p + 1] = 1;
        }
      } else if (foldCodepoint(sc) == foldCodepoint(pc)) {
        next[p + 1] = 1;
      }
    }

    std::swap(curr, next);
  }

  return {};
}

template <typename CharT, bool StopOnSep>
std::basic_string_view<CharT> dispatchPartialMatch(std::basic_string_view<CharT> str,
                                                   std::basic_string_view<CharT> pat)
{
  if (!needsDosOrUnicodeMatcher(str, pat)) {
    return asciiPartialMatch<CharT, StopOnSep>(str, pat);
  }
  return ntfsDosPartialMatch<CharT, StopOnSep>(str, pat);
}

template <typename CharT, bool StopOnSep>
bool dispatchFullMatch(std::basic_string_view<CharT> str,
                       std::basic_string_view<CharT> pattern)
{
  str            = stripLeadingDots(str);
  const auto rem = dispatchPartialMatch<CharT, StopOnSep>(str, pattern);
  if (rem.data() != nullptr && rem.empty()) {
    return true;
  }
  if (endsWithDotStar(pattern)) {
    // cmd.exe / DOS compatibility: trailing .*, .<, "< match extensionless names.
    const auto trimmed = pattern.substr(0, pattern.size() - 2);
    const auto remTrim = dispatchPartialMatch<CharT, StopOnSep>(str, trimmed);
    return remTrim.data() != nullptr && remTrim.empty();
  }
  return false;
}

}  // namespace

namespace usvfs::shared::wildcard
{

bool Match(std::wstring_view str, std::wstring_view pattern)
{
  return dispatchFullMatch<wchar_t, false>(str, pattern);
}

bool Match(LPCWSTR pszString, LPCWSTR pszMatch)
{
  if (pszString == nullptr || pszMatch == nullptr) {
    return false;
  }
  return Match(std::wstring_view(pszString), std::wstring_view(pszMatch));
}

bool Match(std::string_view str, std::string_view pattern)
{
  return dispatchFullMatch<char, true>(str, pattern);
}

bool Match(LPCSTR pszString, LPCSTR pszMatch)
{
  if (pszString == nullptr || pszMatch == nullptr) {
    return false;
  }
  return Match(std::string_view(pszString), std::string_view(pszMatch));
}

std::string_view PartialMatch(std::string_view str, std::string_view pattern)
{
  str            = stripLeadingDots(str);
  const auto rem = dispatchPartialMatch<char, true>(str, pattern);
  if (rem.data() != nullptr && rem.empty()) {
    return rem;
  }
  if (endsWithDotStar(pattern)) {
    const std::string_view effective = pattern.substr(0, pattern.size() - 2);
    const auto remTrim               = dispatchPartialMatch<char, true>(str, effective);
    if (remTrim.data() != nullptr) {
      if (remTrim.empty()) {
        return pattern.substr(pattern.size());
      }
      return pattern.substr(static_cast<size_t>(remTrim.data() - effective.data()));
    }
  }
  return rem;
}

LPCSTR PartialMatch(LPCSTR pszString, LPCSTR pszMatch)
{
  if (pszString == nullptr || pszMatch == nullptr) {
    return nullptr;
  }
  const auto rem =
      PartialMatch(std::string_view(pszString), std::string_view(pszMatch));
  return rem.data();
}

}  // namespace usvfs::shared::wildcard
