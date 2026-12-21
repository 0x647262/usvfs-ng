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

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>

#include <spdlog/formatter.h>
#include <spdlog/spdlog.h>

#include "windows_sane.h"

namespace usvfs::log
{

inline bool isLogfmtBareChar(unsigned char ch) noexcept
{
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
         (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '/' || ch == ':' ||
         ch == '-';
}

inline bool isLogfmtKeyChar(unsigned char ch) noexcept
{
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
         (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-';
}

inline void appendLogfmtValue(std::string& out, std::string_view val)
{
  bool bare = !val.empty();
  if (bare) {
    for (char c : val) {
      if (!isLogfmtBareChar(static_cast<unsigned char>(c))) {
        bare = false;
        break;
      }
    }
  }

  if (bare) {
    out.append(val);
    return;
  }

  out.push_back('"');
  static constexpr char kHex[] = "0123456789abcdef";
  for (char c : val) {
    const unsigned char uc = static_cast<unsigned char>(c);
    switch (uc) {
    case '\\':
      out.append("\\\\");
      break;
    case '"':
      out.append("\\\"");
      break;
    case '\n':
      out.append("\\n");
      break;
    case '\r':
      out.append("\\r");
      break;
    case '\t':
      out.append("\\t");
      break;
    default:
      if (uc < 0x20 || uc == 0x7F) {
        out.append("\\x");
        out.push_back(kHex[(uc >> 4) & 0x0F]);
        out.push_back(kHex[uc & 0x0F]);
      } else {
        out.push_back(c);
      }
      break;
    }
  }
  out.push_back('"');
}

inline void appendLogfmtKey(std::string& out, std::string_view rawKey)
{
  const size_t startPos = out.size();
  bool prevUnderscore   = false;
  for (char c : rawKey) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (isLogfmtKeyChar(uc)) {
      if (uc == '_') {
        if (out.size() == startPos || prevUnderscore) {
          continue;
        }
        prevUnderscore = true;
      } else {
        prevUnderscore = false;
      }
      out.push_back(c);
    } else if (out.size() > startPos && !prevUnderscore) {
      out.push_back('_');
      prevUnderscore = true;
    }
  }
  while (out.size() > startPos && out.back() == '_') {
    out.pop_back();
  }
  if (out.size() == startPos) {
    out.append("field");
  }
}

inline void appendLogfmtField(std::string& out, std::string_view key,
                              std::string_view val)
{
  if (!out.empty() && out.back() != ' ') {
    out.push_back(' ');
  }
  appendLogfmtKey(out, key);
  out.push_back('=');
  appendLogfmtValue(out, val);
}

inline std::string_view logfmtLevelName(spdlog::level::level_enum lvl) noexcept
{
  switch (lvl) {
  case spdlog::level::trace:
    return "trace";
  case spdlog::level::debug:
    return "debug";
  case spdlog::level::info:
    return "info";
  case spdlog::level::warn:
    return "warn";
  case spdlog::level::err:
    return "error";
  case spdlog::level::critical:
    return "critical";
  case spdlog::level::off:
    return "off";
  default:
    return "info";
  }
}

inline void formatLogfmtTimestamp(std::chrono::system_clock::time_point tp,
                                  std::string& out)
{
  const auto msEpoch =
      std::chrono::duration_cast<std::chrono::milliseconds>(tp.time_since_epoch());
  const auto secsEpoch = std::chrono::duration_cast<std::chrono::seconds>(msEpoch);
  int millis           = static_cast<int>((msEpoch - secsEpoch).count());
  if (millis < 0) {
    millis += 1000;
  }
  const std::time_t tt = static_cast<std::time_t>(secsEpoch.count());
  std::tm utc{};
  if (::gmtime_s(&utc, &tt) != 0) {
    out.append("ts=1970-01-01T00:00:00.000Z");
    return;
  }
  char buf[32]{};
  const int n = std::snprintf(
      buf, sizeof(buf), "ts=%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", utc.tm_year + 1900,
      utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec, millis);
  if (n > 0) {
    out.append(buf, static_cast<size_t>(n));
  }
}

inline void formatLogfmtLine(const spdlog::details::log_msg& msg,
                             std::string_view payload, std::string& out)
{
  out.clear();
  out.reserve(payload.size() + 96);

  formatLogfmtTimestamp(msg.time, out);
  appendLogfmtField(out, "level", logfmtLevelName(msg.level));
  const std::string_view loggerName(msg.logger_name.data(), msg.logger_name.size());
  appendLogfmtField(out, "logger", loggerName.empty() ? "usvfs" : loggerName);

  char numBuf[32]{};
  int n = std::snprintf(numBuf, sizeof(numBuf), "%lu",
                        static_cast<unsigned long>(::GetCurrentProcessId()));
  if (n > 0) {
    out.append(" pid=");
    out.append(numBuf, static_cast<size_t>(n));
  }
  n = std::snprintf(numBuf, sizeof(numBuf), "%zu", msg.thread_id);
  if (n > 0) {
    out.append(" tid=");
    out.append(numBuf, static_cast<size_t>(n));
  }

  if (loggerName == "hooks" && payload.starts_with("hook=")) {
    out.push_back(' ');
    out.append(payload);
  } else {
    appendLogfmtField(out, "msg", payload);
  }
}

/// Copies up to `maxBytes` of a formatted logfmt line into `dst`, cleanly
/// closing an open double-quoted value without splitting escape sequences
/// (`\\`, `\"`, `\n`, `\r`, `\t`, `\xHH`) or UTF-8 multibyte codepoints.
inline size_t truncateLogfmtLine(std::string_view line, size_t maxBytes,
                                 char* dst) noexcept
{
  if (dst == nullptr || maxBytes == 0) {
    return 0;
  }
  if (line.size() <= maxBytes) {
    std::memcpy(dst, line.data(), line.size());
    return line.size();
  }

  std::memcpy(dst, line.data(), maxBytes);
  bool inQuotes          = false;
  bool escaped           = false;
  int hexRemain          = 0;
  int utf8Remain         = 0;
  size_t openQuotePos    = 0;
  size_t lastCompletePos = 0;
  bool hasCompletePos    = false;

  for (size_t i = 0; i < maxBytes; ++i) {
    const unsigned char uc = static_cast<unsigned char>(dst[i]);
    if (!inQuotes) {
      if (uc == '"') {
        inQuotes     = true;
        openQuotePos = i;
        escaped      = false;
        hexRemain    = 0;
        utf8Remain   = 0;
        if (i + 1 < maxBytes) {
          lastCompletePos = i + 1;
          hasCompletePos  = true;
        } else {
          hasCompletePos = false;
        }
      }
      continue;
    }

    if (hexRemain > 0) {
      --hexRemain;
      if (hexRemain == 0 && i + 1 < maxBytes) {
        lastCompletePos = i + 1;
        hasCompletePos  = true;
      }
      continue;
    }

    if (escaped) {
      escaped = false;
      if (uc == 'x') {
        hexRemain = 2;
      } else if (i + 1 < maxBytes) {
        lastCompletePos = i + 1;
        hasCompletePos  = true;
      }
      continue;
    }

    if (utf8Remain > 0) {
      if ((uc & 0xC0u) == 0x80u) {
        --utf8Remain;
        if (utf8Remain == 0 && i + 1 < maxBytes) {
          lastCompletePos = i + 1;
          hasCompletePos  = true;
        }
        continue;
      }
      utf8Remain = 0;
    }

    if (uc == '\\') {
      escaped = true;
      continue;
    }
    if (uc == '"') {
      inQuotes       = false;
      hasCompletePos = false;
      continue;
    }
    if (uc >= 0xF0u) {
      utf8Remain = 3;
      continue;
    }
    if (uc >= 0xE0u) {
      utf8Remain = 2;
      continue;
    }
    if (uc >= 0xC0u) {
      utf8Remain = 1;
      continue;
    }

    if (i + 1 < maxBytes) {
      lastCompletePos = i + 1;
      hasCompletePos  = true;
    }
  }

  if (inQuotes) {
    if (hasCompletePos && lastCompletePos < maxBytes) {
      dst[lastCompletePos] = '"';
      return lastCompletePos + 1;
    }
    // Opening quote landed at maxBytes - 1 (no room for closing quote): drop it.
    return openQuotePos;
  }
  return maxBytes;
}

class LogfmtFormatter final : public spdlog::formatter
{
public:
  void format(const spdlog::details::log_msg& msg, spdlog::memory_buf_t& dest) override
  {
    std::string line;
    formatLogfmtLine(msg, std::string_view(msg.payload.data(), msg.payload.size()),
                     line);
    line.push_back('\n');
    dest.append(line.data(), line.data() + line.size());
  }

  std::unique_ptr<spdlog::formatter> clone() const override
  {
    return spdlog::details::make_unique<LogfmtFormatter>();
  }
};

}  // namespace usvfs::log
