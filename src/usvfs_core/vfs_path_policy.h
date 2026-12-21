#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace usvfs::core
{

// Branchless ASCII case-folding (locale-independent, safe for UTF-8 path segments).
constexpr unsigned char asciiFoldLower(unsigned char c) noexcept
{
  return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + ('a' - 'A')) : c;
}

constexpr int asciiICompare(std::string_view lhs, std::string_view rhs) noexcept
{
  const size_t minLen = lhs.size() < rhs.size() ? lhs.size() : rhs.size();
  for (size_t i = 0; i < minLen; ++i) {
    const unsigned char a = asciiFoldLower(static_cast<unsigned char>(lhs[i]));
    const unsigned char b = asciiFoldLower(static_cast<unsigned char>(rhs[i]));
    if (a != b) {
      return a < b ? -1 : 1;
    }
  }
  if (lhs.size() == rhs.size()) {
    return 0;
  }
  return lhs.size() < rhs.size() ? -1 : 1;
}

constexpr bool asciiIEquals(std::string_view lhs, std::string_view rhs) noexcept
{
  return lhs.size() == rhs.size() && asciiICompare(lhs, rhs) == 0;
}

template <typename CharT>
constexpr bool startsWithIgnoreCase(std::basic_string_view<CharT> s,
                                    std::basic_string_view<CharT> prefix) noexcept
{
  if (s.size() < prefix.size()) {
    return false;
  }
  for (size_t i = 0; i < prefix.size(); ++i) {
    auto fold = [](CharT c) noexcept -> unsigned int {
      if (c >= static_cast<CharT>('A') && c <= static_cast<CharT>('Z')) {
        return static_cast<unsigned int>(c + ('a' - 'A'));
      }
      return static_cast<unsigned int>(c);
    };
    if (fold(s[i]) != fold(prefix[i])) {
      return false;
    }
  }
  return true;
}

template <typename CharT>
constexpr bool interestingPathImpl(std::basic_string_view<CharT> path) noexcept
{
  if (path.empty() || path[0] == static_cast<CharT>('\0')) {
    return false;
  }
  // Ignore \\.\ unless it's \\.\?:
  if (path.size() >= 4 && path[0] == static_cast<CharT>('\\') &&
      path[1] == static_cast<CharT>('\\') && path[2] == static_cast<CharT>('.') &&
      path[3] == static_cast<CharT>('\\')) {
    if (path.size() < 6 || path[4] == static_cast<CharT>('\0') ||
        path[5] != static_cast<CharT>(':')) {
      return false;
    }
  }
  // Ignore hid# device paths
  if (path.size() >= 4 &&
      (path[0] == static_cast<CharT>('h') || path[0] == static_cast<CharT>('H')) &&
      (path[1] == static_cast<CharT>('i') || path[1] == static_cast<CharT>('I')) &&
      (path[2] == static_cast<CharT>('d') || path[2] == static_cast<CharT>('D')) &&
      path[3] == static_cast<CharT>('#')) {
    return false;
  }
  return true;
}

constexpr bool interestingPath(const char* path) noexcept
{
  return path != nullptr && interestingPathImpl(std::string_view(path));
}

constexpr bool interestingPath(const wchar_t* path) noexcept
{
  return path != nullptr && interestingPathImpl(std::wstring_view(path));
}

constexpr bool interestingPath(std::string_view path) noexcept
{
  return interestingPathImpl(path);
}

constexpr bool interestingPath(std::wstring_view path) noexcept
{
  return interestingPathImpl(path);
}

// Validates and strips "\??\" or "\\?\" prefix safely (never reads past size).
constexpr bool hasNtPrefix(std::wstring_view path) noexcept
{
  return path.size() >= 4 && path[0] == L'\\' && path[2] == L'?' && path[3] == L'\\' &&
         (path[1] == L'?' || path[1] == L'\\');
}

constexpr std::wstring_view stripNtPrefix(std::wstring_view path) noexcept
{
  if (hasNtPrefix(path)) {
    return path.substr(4);
  }
  return path;
}

inline bool isDevicePath(std::wstring_view path) noexcept
{
  constexpr std::wstring_view kDevicePrefix = L"\\Device\\";
  return startsWithIgnoreCase(path, kDevicePrefix);
}

inline void normalizeSeparators(std::wstring& path) noexcept
{
  if (!path.empty() && !startsWithIgnoreCase<wchar_t>(path, L"hid#")) {
    std::replace(path.begin(), path.end(), L'/', L'\\');
  }
}

// Converts a Win32 path to an NT object-manager path:
//   - "\??\..."            -> unchanged (separators normalized)
//   - "\\?\..."            -> "\??\..." (including "\\?\UNC\..." -> "\??\UNC\...")
//   - "\\server\share\..." -> "\??\UNC\server\share\..."
//   - "C:\..."             -> "\??\C:\..."
inline std::wstring ensureNtPrefix(std::wstring_view path)
{
  std::wstring out(path);
  std::replace(out.begin(), out.end(), L'/', L'\\');

  if (out.size() >= 4 && out[0] == L'\\' && out[1] == L'?' && out[2] == L'?' &&
      out[3] == L'\\') {
    return out;
  }
  if (out.size() >= 4 && out[0] == L'\\' && out[1] == L'\\' && out[2] == L'?' &&
      out[3] == L'\\') {
    out[1] = L'?';
    return out;
  }
  if (out.size() >= 2 && out[0] == L'\\' && out[1] == L'\\') {
    // Map UNC path "\\server\share" -> "\??\UNC\server\share".
    std::wstring unc;
    unc.reserve(out.size() + 6);
    unc.append(LR"(\??\UNC\)");
    unc.append(out.data() + 2, out.size() - 2);
    return unc;
  }
  out.insert(0, LR"(\??\)");
  return out;
}

inline void trimTrailingSlashIfNeeded(std::wstring_view originalInput,
                                      std::wstring& targetPath) noexcept
{
  if (targetPath.empty()) {
    return;
  }
  const wchar_t lastOut = targetPath.back();
  const wchar_t lastIn  = originalInput.empty() ? L'\0' : originalInput.back();
  if ((lastOut == L'\\' || lastOut == L'/') && !(lastIn == L'\\' || lastIn == L'/')) {
    targetPath.pop_back();
  }
}

struct CommandLineToken
{
  size_t tokenStart{0};
  size_t tokenLength{0};
  size_t endIndex{0};
  bool wasQuoted{false};
  bool unterminatedQuote{false};
};

// Pure C++20 extractor for the leading executable token in a Win32 command line.
// Handles leading whitespace, quoted paths with escaped quotes, unterminated
// quotes, unquoted tokens, empty strings, and trailing arguments.
constexpr CommandLineToken extractCommandLineToken(std::wstring_view cmdLine) noexcept
{
  CommandLineToken out;
  size_t start = 0;
  while (start < cmdLine.size() &&
         (cmdLine[start] == L' ' || cmdLine[start] == L'\t')) {
    ++start;
  }
  if (start >= cmdLine.size()) {
    out.tokenStart = start;
    out.endIndex   = start;
    return out;
  }

  if (cmdLine[start] == L'"') {
    out.wasQuoted  = true;
    out.tokenStart = start + 1;
    size_t scan    = out.tokenStart;
    int escaped    = 0;
    while (scan < cmdLine.size() && (cmdLine[scan] != L'"' || escaped % 2 != 0)) {
      escaped = (cmdLine[scan] == L'\\') ? (escaped + 1) : 0;
      ++scan;
    }
    out.tokenLength = scan - out.tokenStart;
    if (scan < cmdLine.size() && cmdLine[scan] == L'"') {
      out.endIndex          = scan + 1;
      out.unterminatedQuote = false;
    } else {
      out.endIndex          = scan;
      out.unterminatedQuote = true;
    }
    return out;
  }

  out.tokenStart = start;
  size_t scan    = start;
  while (scan < cmdLine.size() && cmdLine[scan] != L' ' && cmdLine[scan] != L'\t') {
    ++scan;
  }
  out.tokenLength = scan - start;
  out.endIndex    = scan;
  return out;
}

// Pure lexical path canonicalizer (no filesystem syscalls, no Boost dependency).
// Returns true when a DOS/NT path requires lexical canonicalization
// (forward slashes, dot/dotdot segments, interior double backslashes, or
// non-verbatim trailing spaces/dots on a segment).
constexpr bool needsLexicalCanonicalize(std::wstring_view path, bool verbatim) noexcept
{
  const bool isVerbatim = verbatim || hasNtPrefix(path);
  for (size_t i = 0; i < path.size(); ++i) {
    const wchar_t ch = path[i];
    if (ch == L'/') {
      return true;
    }
    if (ch == L'\\' && i > 0 && i + 1 < path.size() && path[i + 1] == L'\\') {
      return true;
    }
    if (ch == L'.') {
      if (i + 1 < path.size() && path[i + 1] == L'.') {
        return true;
      }
      if (i > 0 && path[i - 1] == L'\\' &&
          (i + 1 == path.size() || path[i + 1] == L'\\')) {
        return true;
      }
    }
    if (!isVerbatim && (ch == L' ' || ch == L'.') &&
        (i + 1 == path.size() || path[i + 1] == L'\\')) {
      return true;
    }
  }
  return false;
}

constexpr bool needsLexicalCanonicalize(std::wstring_view path) noexcept
{
  return needsLexicalCanonicalize(path, hasNtPrefix(path));
}

// Uses a 64-segment stack array and spills to std::vector<size_t> only beyond 64.
inline std::wstring canonicalizeLexical(std::wstring_view rawPath, bool verbatim)
{
  if (rawPath.empty()) {
    return {};
  }

  const bool isVerbatim   = verbatim || hasNtPrefix(rawPath);
  std::wstring_view input = stripNtPrefix(rawPath);
  if (input.empty()) {
    return {};
  }

  std::wstring prefix;
  size_t pos = 0;

  if (input.size() >= 2 && input[1] == L':') {
    prefix.assign(input.substr(0, 2));
    pos = 2;
    if (pos < input.size() && (input[pos] == L'\\' || input[pos] == L'/')) {
      prefix.push_back(L'\\');
      while (pos < input.size() && (input[pos] == L'\\' || input[pos] == L'/')) {
        ++pos;
      }
    }
  } else if (input.size() >= 2 && (input[0] == L'\\' || input[0] == L'/') &&
             (input[1] == L'\\' || input[1] == L'/')) {
    prefix = LR"(\\)";
    pos    = 2;
    while (pos < input.size() && (input[pos] == L'\\' || input[pos] == L'/')) {
      ++pos;
    }
  } else if (input[0] == L'\\' || input[0] == L'/') {
    prefix = L"\\";
    pos    = 1;
    while (pos < input.size() && (input[pos] == L'\\' || input[pos] == L'/')) {
      ++pos;
    }
  }

  const bool trailingSlash = (input.back() == L'\\' || input.back() == L'/');
  std::wstring_view rest   = input.substr(pos);

  auto isSep = [](wchar_t c) noexcept {
    return c == L'\\' || c == L'/';
  };

  std::wstring result          = prefix;
  constexpr size_t kStackDepth = 64;
  size_t stackOffsets[kStackDepth];
  std::vector<size_t> heapOffsets;
  size_t depth = 0;

  auto pushOffset = [&](size_t off) {
    if (depth < kStackDepth && heapOffsets.empty()) {
      stackOffsets[depth++] = off;
      return;
    }
    if (heapOffsets.empty()) {
      heapOffsets.assign(stackOffsets, stackOffsets + depth);
    }
    heapOffsets.push_back(off);
    ++depth;
  };

  auto popOffset = [&]() -> size_t {
    --depth;
    if (!heapOffsets.empty()) {
      const size_t off = heapOffsets.back();
      heapOffsets.pop_back();
      return off;
    }
    return stackOffsets[depth];
  };

  size_t i = 0;
  while (i < rest.size()) {
    while (i < rest.size() && isSep(rest[i])) {
      ++i;
    }
    if (i >= rest.size()) {
      break;
    }
    const size_t start = i;
    while (i < rest.size() && !isSep(rest[i])) {
      ++i;
    }
    std::wstring_view seg = rest.substr(start, i - start);
    if (seg == L".") {
      continue;
    }
    if (seg == L"..") {
      if (depth > 0) {
        result.resize(popOffset());
      } else if (prefix.empty()) {
        if (!result.empty() && result.back() != L'\\') {
          result.push_back(L'\\');
        }
        result.append(L"..");
      }
      continue;
    }
    if (!isVerbatim) {
      // Match RtlDosPathNameToNtPathName_U: strip trailing spaces/dots on
      // non-verbatim Win32 path segments.
      while (!seg.empty() && (seg.back() == L' ' || seg.back() == L'.')) {
        seg.remove_suffix(1);
      }
      if (seg.empty()) {
        continue;
      }
    }
    pushOffset(result.size());
    if (!result.empty() && result.back() != L'\\') {
      result.push_back(L'\\');
    }
    result.append(seg);
  }

  if (trailingSlash && !result.empty() && result.back() != L'\\') {
    result.push_back(L'\\');
  }
  return result;
}

inline std::wstring canonicalizeLexical(std::wstring_view rawPath)
{
  return canonicalizeLexical(rawPath, hasNtPrefix(rawPath));
}

namespace detail
{
  inline void appendUtf8CodePoint(std::string& out, uint32_t cp)
  {
    if (cp < 0x80u) {
      out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
      out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
      out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
      out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }

  inline void encodeUtf16ToUtf8(std::wstring_view wide, std::string& out)
  {
    out.clear();
    out.reserve(wide.size());
    for (size_t i = 0; i < wide.size(); ++i) {
      uint32_t cp = static_cast<uint32_t>(static_cast<uint16_t>(wide[i]));
      if (cp >= 0xD800u && cp <= 0xDBFFu) {
        if (i + 1 < wide.size()) {
          const uint32_t low =
              static_cast<uint32_t>(static_cast<uint16_t>(wide[i + 1]));
          if (low >= 0xDC00u && low <= 0xDFFFu) {
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
            ++i;
          } else {
            cp = 0xFFFDu;
          }
        } else {
          cp = 0xFFFDu;
        }
      } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
        cp = 0xFFFDu;
      }
      appendUtf8CodePoint(out, cp);
    }
  }
}  // namespace detail

// Stack-buffered pure C++20 UTF-16 -> UTF-8 converter (zero Windows.h dependency).
// Zero heap allocations for ASCII paths up to 512 characters.
class Utf8PathBuffer
{
public:
  static constexpr size_t kStackCapacity = 512;

  Utf8PathBuffer() = default;

  explicit Utf8PathBuffer(std::wstring_view wide) { assign(wide); }

  Utf8PathBuffer(const Utf8PathBuffer&)            = delete;
  Utf8PathBuffer& operator=(const Utf8PathBuffer&) = delete;

  std::string_view assign(std::wstring_view wide)
  {
    m_Heap.clear();
    m_StackLen = 0;

    if (wide.empty()) {
      m_View = {};
      return m_View;
    }

    // Fast path: pure ASCII fitting in stack buffer.
    if (wide.size() <= kStackCapacity) {
      bool allAscii = true;
      for (size_t i = 0; i < wide.size(); ++i) {
        const uint32_t ch = static_cast<uint32_t>(static_cast<uint16_t>(wide[i]));
        if (ch >= 0x80u) {
          allAscii = false;
          break;
        }
        m_Stack[i] = static_cast<char>(ch);
      }
      if (allAscii) {
        m_StackLen = wide.size();
        m_View     = std::string_view(m_Stack, m_StackLen);
        return m_View;
      }
    }

    detail::encodeUtf16ToUtf8(wide, m_Heap);
    m_View = std::string_view(m_Heap.data(), m_Heap.size());
    return m_View;
  }

  std::string_view view() const noexcept { return m_View; }

private:
  char m_Stack[kStackCapacity]{};
  size_t m_StackLen{0};
  std::string m_Heap;
  std::string_view m_View;
};

// Pure C++20 UTF-8 -> UTF-16 converter (BMP + surrogate pairs, zero Windows.h).
inline std::wstring utf8ToUtf16(std::string_view utf8)
{
  std::wstring out;
  if (utf8.empty()) {
    return out;
  }
  out.reserve(utf8.size());

  size_t i = 0;
  while (i < utf8.size()) {
    const uint8_t b0 = static_cast<uint8_t>(utf8[i]);
    uint32_t cp      = 0xFFFDu;

    if (b0 < 0x80u) {
      cp = b0;
      ++i;
    } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < utf8.size()) {
      const uint8_t b1 = static_cast<uint8_t>(utf8[i + 1]);
      if ((b1 & 0xC0u) == 0x80u) {
        cp = ((b0 & 0x1Fu) << 6) | (b1 & 0x3Fu);
        if (cp < 0x80u) {
          cp = 0xFFFDu;
        }
        i += 2;
      } else {
        ++i;
      }
    } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < utf8.size()) {
      const uint8_t b1 = static_cast<uint8_t>(utf8[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(utf8[i + 2]);
      if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
        cp = ((b0 & 0x0Fu) << 12) | ((b1 & 0x3Fu) << 6) | (b2 & 0x3Fu);
        if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) {
          cp = 0xFFFDu;
        }
        i += 3;
      } else {
        ++i;
      }
    } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < utf8.size()) {
      const uint8_t b1 = static_cast<uint8_t>(utf8[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(utf8[i + 2]);
      const uint8_t b3 = static_cast<uint8_t>(utf8[i + 3]);
      if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
        cp = ((b0 & 0x07u) << 18) | ((b1 & 0x3Fu) << 12) | ((b2 & 0x3Fu) << 6) |
             (b3 & 0x3Fu);
        if (cp < 0x10000u || cp > 0x10FFFFu) {
          cp = 0xFFFDu;
        }
        i += 4;
      } else {
        ++i;
      }
    } else {
      ++i;
    }

    if (cp <= 0xFFFFu) {
      out.push_back(static_cast<wchar_t>(cp));
    } else {
      cp -= 0x10000u;
      out.push_back(static_cast<wchar_t>(0xD800u + (cp >> 10)));
      out.push_back(static_cast<wchar_t>(0xDC00u + (cp & 0x3FFu)));
    }
  }
  return out;
}

// Joins targetDir + relative(lookupPath, baseDir) using Windows separators.
inline std::wstring joinRelativeTarget(std::wstring_view baseDir,
                                       std::wstring_view targetDir,
                                       std::wstring_view fullLookupPath)
{
  std::wstring_view rel = fullLookupPath;
  if (fullLookupPath.size() >= baseDir.size()) {
    rel = fullLookupPath.substr(baseDir.size());
    while (!rel.empty() && (rel.front() == L'\\' || rel.front() == L'/')) {
      rel.remove_prefix(1);
    }
  }

  std::wstring result(targetDir);
  if (!rel.empty()) {
    if (!result.empty() && result.back() != L'\\' && result.back() != L'/') {
      result.push_back(L'\\');
    }
    result.append(rel);
  }
  normalizeSeparators(result);
  return result;
}

}  // namespace usvfs::core
