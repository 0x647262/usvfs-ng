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
#include "directory_enumerator.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <numeric>
#include <unordered_map>

#include <unicode_case.h>

#include "hooks/file_information_utils.h"

namespace usvfs
{

namespace
{

  class BulkBufferLease
  {
  public:
    explicit BulkBufferLease(size_t size) noexcept
    {
      if (size == kPoolSlotBytes) {
        Pool& pool = instance();
        for (size_t i = 0; i < kSlots; ++i) {
          bool expected = false;
          if (pool.inUse[i].compare_exchange_strong(expected, true,
                                                    std::memory_order_acquire)) {
            uint8_t* ptr = pool.buffers[i].load(std::memory_order_relaxed);
            if (ptr == nullptr) {
              ptr = new (std::nothrow) uint8_t[size];
              if (ptr == nullptr) {
                pool.inUse[i].store(false, std::memory_order_release);
                break;
              }
              pool.buffers[i].store(ptr, std::memory_order_relaxed);
            }
            m_Data = ptr;
            m_Size = size;
            m_Slot = i;
            return;
          }
        }
      }
      // Non-throwing fallback when >kSlots threads bulk-scan simultaneously
      // (or non-standard size); caller gracefully falls back on nullptr.
      m_Fallback.reset(new (std::nothrow) uint8_t[size]);
      m_Data = m_Fallback.get();
      m_Size = m_Data != nullptr ? size : 0;
    }

    ~BulkBufferLease() noexcept
    {
      if (m_Slot < kSlots) {
        instance().inUse[m_Slot].store(false, std::memory_order_release);
      }
    }

    BulkBufferLease(const BulkBufferLease&)            = delete;
    BulkBufferLease& operator=(const BulkBufferLease&) = delete;

    uint8_t* data() const noexcept { return m_Data; }
    size_t size() const noexcept { return m_Size; }

  private:
    static constexpr size_t kSlots         = 4;
    static constexpr size_t kPoolSlotBytes = 65536;
    struct Pool
    {
      std::atomic<bool> inUse[kSlots]{};
      std::atomic<uint8_t*> buffers[kSlots]{};
    };

    static Pool& instance() noexcept
    {
      // Intentionally leaked so DLL_PROCESS_DETACH / DLL_THREAD_DETACH remain
      // loader-lock-safe and re-entrancy-safe.
      static Pool* const p = new Pool();
      return *p;
    }

    uint8_t* m_Data{nullptr};
    size_t m_Size{0};
    size_t m_Slot{kSlots};
    std::unique_ptr<uint8_t[]> m_Fallback;
  };

  bool hasNextEntryOffset(FILE_INFORMATION_CLASS infoClass) noexcept
  {
    switch (infoClass) {
    case FileNameInformation:
    case FileNormalizedNameInformation:
    case FileRenameInformation:
    case FileAllInformation:
      return false;
    default:
      return FileInformationHasFileName(infoClass);
    }
  }

  NTSTATUS defaultQueryDirectory(HANDLE dirHandle, PVOID buffer, ULONG bufferSize,
                                 FILE_INFORMATION_CLASS infoClass,
                                 BOOLEAN returnSingleEntry, PUNICODE_STRING fileName,
                                 BOOLEAN restartScan, ULONG_PTR& bytesReturned)
  {
    IO_STATUS_BLOCK iosb  = {};
    const NTSTATUS status = ::NtQueryDirectoryFile(
        dirHandle, nullptr, nullptr, nullptr, &iosb, buffer, bufferSize, infoClass,
        returnSingleEntry, fileName, restartScan);
    bytesReturned = iosb.Information;
    return status;
  }

  HANDLE defaultOpenDirectory(const std::wstring& dirPath)
  {
    return ::CreateFileW(dirPath.c_str(), GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  }

  void defaultCloseDirectory(HANDLE dirHandle)
  {
    if (dirHandle != nullptr && dirHandle != INVALID_HANDLE_VALUE) {
      ::CloseHandle(dirHandle);
    }
  }

  void trimTrailingDotSegmentInPlace(std::wstring& out)
  {
    while (!out.empty()) {
      if (out.size() >= 2 && out.back() == L'.' &&
          (out[out.size() - 2] == L'\\' || out[out.size() - 2] == L'/')) {
        out.resize(out.size() - 2);
        continue;
      }
      // Strip trailing slashes except drive roots (e.g. "C:\") or lone root slash.
      if ((out.back() == L'\\' || out.back() == L'/') &&
          !(out.size() == 3 && out[1] == L':') && out.size() > 1) {
        out.pop_back();
        continue;
      }
      break;
    }
  }

  void normalizeKeyInto(std::wstring_view name, std::wstring& out)
  {
    out.clear();
    out.reserve(name.size());
    for (wchar_t ch : name) {
      out.push_back(usvfs::shared::upcaseUnicodeChar(ch));
    }
  }

  struct WantedSlot
  {
    size_t first{0};
    std::vector<size_t> extras;
  };

}  // namespace

// ---------------------------------------------------------------------------
// FileInformationBufferWriter
// ---------------------------------------------------------------------------

FileInformationBufferWriter::FileInformationBufferWriter(
    PVOID buffer, ULONG capacity, FILE_INFORMATION_CLASS infoClass) noexcept
    : m_Buffer(static_cast<uint8_t*>(buffer)), m_Capacity(capacity),
      m_InfoClass(infoClass), m_HeaderSize(GetFileInformationFixedHeaderSize(infoClass))
{}

NTSTATUS FileInformationBufferWriter::appendEntry(LPCVOID sourceEntry,
                                                  ULONG sourceBytes,
                                                  std::wstring_view overrideName)
{
  if (m_Buffer == nullptr || sourceEntry == nullptr || m_HeaderSize == 0 ||
      !FileInformationHasFileName(m_InfoClass)) {
    return STATUS_INFO_LENGTH_MISMATCH;
  }

  if (m_EntryCount == 0 && m_Capacity < m_HeaderSize) {
    return STATUS_INFO_LENGTH_MISMATCH;
  }

  if (sourceBytes < m_HeaderSize) {
    return STATUS_INFO_LENGTH_MISMATCH;
  }

  ULONG srcNameBytes = 0;
  if (!GetFileInformationNameLengthBytes(m_InfoClass, sourceEntry, srcNameBytes)) {
    return STATUS_INFO_LENGTH_MISMATCH;
  }

  // Overflow-safe check that FileName fits within sourceBytes
  if (static_cast<size_t>(srcNameBytes) >
      static_cast<size_t>(sourceBytes) - m_HeaderSize) {
    return STATUS_INFO_LENGTH_MISMATCH;
  }

  size_t outNameBytes = srcNameBytes;
  bool replaceName    = false;
  if (!overrideName.empty()) {
    constexpr size_t kMaxWChars =
        static_cast<size_t>(std::numeric_limits<ULONG>::max()) / sizeof(WCHAR);
    if (overrideName.size() > kMaxWChars) {
      return STATUS_BUFFER_OVERFLOW;
    }
    outNameBytes = overrideName.size() * sizeof(WCHAR);
    replaceName  = true;
  }

  if (m_HeaderSize >
      static_cast<size_t>(std::numeric_limits<ULONG>::max()) - outNameBytes) {
    return STATUS_BUFFER_OVERFLOW;
  }
  const size_t rawEntrySize = m_HeaderSize + outNameBytes;

  // Only pad the previous entry to 8 bytes when appending a subsequent entry.
  const size_t writeOffset = (m_EntryCount > 0) ? alignUp8(m_Written) : 0;
  if (writeOffset > m_Capacity ||
      rawEntrySize > static_cast<size_t>(m_Capacity) - writeOffset) {
    if (m_EntryCount == 0 && m_Capacity < m_HeaderSize) {
      return STATUS_INFO_LENGTH_MISMATCH;
    }
    return STATUS_BUFFER_OVERFLOW;
  }

  const uint8_t* src = static_cast<const uint8_t*>(sourceEntry);
  uint8_t* dst       = m_Buffer + writeOffset;

  // Zero padding bytes between previous entry end and aligned writeOffset.
  if (writeOffset > m_Written) {
    std::memset(m_Buffer + m_Written, 0, writeOffset - m_Written);
  }

  std::memcpy(dst, src, m_HeaderSize);
  if (replaceName) {
    if (outNameBytes > 0) {
      std::memcpy(dst + m_HeaderSize, overrideName.data(), outNameBytes);
    }
    SetFileInformationNameLengthBytes(m_InfoClass, dst,
                                      static_cast<ULONG>(outNameBytes));
    ClearFileInformationShortName(m_InfoClass, dst);
  } else if (outNameBytes > 0) {
    std::memcpy(dst + m_HeaderSize, src + m_HeaderSize, outNameBytes);
  }

  // Defensive NUL-terminator in unused slack bytes (without changing m_Written)
  // for legacy callers (and tvfs_test) that pass info->FileName directly to wcscmp.
  if (writeOffset + rawEntrySize + sizeof(WCHAR) <= m_Capacity) {
    constexpr WCHAR kNull = L'\0';
    std::memcpy(dst + rawEntrySize, &kNull, sizeof(WCHAR));
  }

  if (m_EntryCount > 0) {
    const ULONG delta = static_cast<ULONG>(writeOffset - m_LastEntryOffset);
    SetFileInformationOffset(m_InfoClass, m_Buffer + m_LastEntryOffset, delta);
  }
  SetFileInformationOffset(m_InfoClass, dst, 0);

  m_LastEntryOffset = static_cast<ULONG>(writeOffset);
  m_Written         = static_cast<ULONG>(writeOffset + rawEntrySize);
  ++m_EntryCount;
  return STATUS_SUCCESS;
}

void FileInformationBufferWriter::finalize() noexcept
{
  if (m_Buffer != nullptr && m_EntryCount > 0) {
    SetFileInformationOffset(m_InfoClass, m_Buffer + m_LastEntryOffset, 0);
  }
}

// ---------------------------------------------------------------------------
// VirtualDirectoryEnumerator
// ---------------------------------------------------------------------------

VirtualDirectoryEnumerator::VirtualDirectoryEnumerator(DirectoryQueryFn queryFn,
                                                       DirectoryOpenFn openFn,
                                                       DirectoryCloseFn closeFn)
    : m_QueryFn(queryFn ? std::move(queryFn) : defaultQueryDirectory),
      m_OpenFn(openFn ? std::move(openFn) : defaultOpenDirectory),
      m_CloseFn(closeFn ? std::move(closeFn) : defaultCloseDirectory)
{}

VirtualDirectoryEnumerator::~VirtualDirectoryEnumerator()
{
  closeCachedDirHandle();
}

VirtualDirectoryEnumerator::VirtualDirectoryEnumerator(
    VirtualDirectoryEnumerator&& other) noexcept
    : m_QueryFn(std::move(other.m_QueryFn)), m_OpenFn(std::move(other.m_OpenFn)),
      m_CloseFn(std::move(other.m_CloseFn)),
      m_ParentGroups(std::move(other.m_ParentGroups)),
      m_Entries(std::move(other.m_Entries)), m_NextIndex(other.m_NextIndex),
      m_SelectivePattern(other.m_SelectivePattern),
      m_PendingBytes(std::move(other.m_PendingBytes)),
      m_PendingSlices(std::move(other.m_PendingSlices)),
      m_PendingCursor(other.m_PendingCursor),
      m_CachedNormKey(std::move(other.m_CachedNormKey)),
      m_CachedDirHandle(other.m_CachedDirHandle),
      m_SeenFiles(std::move(other.m_SeenFiles)),
      m_ShadowedFiles(std::move(other.m_ShadowedFiles)),
      m_EmittedVirtualFiles(std::move(other.m_EmittedVirtualFiles)),
      m_SkipSuffixes(std::move(other.m_SkipSuffixes)),
      m_SkipDirectories(std::move(other.m_SkipDirectories)),
      m_ScratchBuffer(std::move(other.m_ScratchBuffer))
{
  other.m_NextIndex        = 0;
  other.m_SelectivePattern = false;
  other.m_PendingCursor    = 0;
  other.m_CachedDirHandle  = INVALID_HANDLE_VALUE;
  other.m_CachedNormKey.clear();
}

VirtualDirectoryEnumerator&
VirtualDirectoryEnumerator::operator=(VirtualDirectoryEnumerator&& other) noexcept
{
  if (this != &other) {
    closeCachedDirHandle();
    m_QueryFn             = std::move(other.m_QueryFn);
    m_OpenFn              = std::move(other.m_OpenFn);
    m_CloseFn             = std::move(other.m_CloseFn);
    m_ParentGroups        = std::move(other.m_ParentGroups);
    m_Entries             = std::move(other.m_Entries);
    m_NextIndex           = other.m_NextIndex;
    m_SelectivePattern    = other.m_SelectivePattern;
    m_PendingBytes        = std::move(other.m_PendingBytes);
    m_PendingSlices       = std::move(other.m_PendingSlices);
    m_PendingCursor       = other.m_PendingCursor;
    m_CachedNormKey       = std::move(other.m_CachedNormKey);
    m_CachedDirHandle     = other.m_CachedDirHandle;
    m_SeenFiles           = std::move(other.m_SeenFiles);
    m_ShadowedFiles       = std::move(other.m_ShadowedFiles);
    m_EmittedVirtualFiles = std::move(other.m_EmittedVirtualFiles);
    m_SkipSuffixes        = std::move(other.m_SkipSuffixes);
    m_SkipDirectories     = std::move(other.m_SkipDirectories);
    m_ScratchBuffer       = std::move(other.m_ScratchBuffer);

    other.m_NextIndex        = 0;
    other.m_SelectivePattern = false;
    other.m_PendingCursor    = 0;
    other.m_CachedDirHandle  = INVALID_HANDLE_VALUE;
    other.m_CachedNormKey.clear();
  }
  return *this;
}

void VirtualDirectoryEnumerator::setEntries(std::vector<VirtualDirectoryEntry> entries)
{
  std::vector<PreSplitDirectoryEntry> preSplit;
  preSplit.reserve(entries.size());
  for (auto& entry : entries) {
    trimTrailingDotSegmentInPlace(entry.realPath);
    PreSplitDirectoryEntry ps;
    ps.parentDir   = extractParentDir(entry.realPath);
    ps.realLeaf    = extractFileName(entry.realPath);
    ps.virtualName = std::move(entry.virtualName);
    preSplit.push_back(std::move(ps));
  }
  setPreSplitEntries(std::move(preSplit), /*shadowVirtualNames=*/false);
}

void VirtualDirectoryEnumerator::setPreSplitEntries(
    std::vector<PreSplitDirectoryEntry> entries, bool shadowVirtualNames,
    bool selectivePattern)
{
  closeCachedDirHandle();
  m_NextIndex        = 0;
  m_SelectivePattern = selectivePattern;
  m_PendingSlices.clear();
  m_PendingBytes.clear();
  m_PendingCursor = 0;
  m_EmittedVirtualFiles.clear();
  m_ParentGroups.clear();
  m_Entries.clear();

  if (entries.empty()) {
    return;
  }

  std::unordered_map<std::wstring, uint32_t, WStringViewHash, WStringViewEqual>
      groupLookup;
  std::wstring lastParentRaw;
  uint32_t lastGroupId = 0;
  bool hasLastGroup    = false;

  std::vector<PreparedEntry> tempEntries;
  tempEntries.reserve(entries.size());
  std::vector<size_t> groupCounts;

  if (shadowVirtualNames) {
    m_ShadowedFiles.reserve(m_ShadowedFiles.size() + entries.size());
  }

  std::wstring parentNormScratch;
  std::wstring virtualNormScratch;

  for (auto& entry : entries) {
    if (!entry.parentDir.empty()) {
      const wchar_t tail = entry.parentDir.back();
      if (tail == L'\\' || tail == L'/' || tail == L'.') {
        trimTrailingDotSegmentInPlace(entry.parentDir);
      }
    }

    uint32_t groupId = 0;
    if (hasLastGroup && entry.parentDir == lastParentRaw) {
      groupId = lastGroupId;
    } else {
      normalizeKeyInto(entry.parentDir, parentNormScratch);
      auto it = groupLookup.find(std::wstring_view(parentNormScratch));
      if (it != groupLookup.end()) {
        groupId = it->second;
      } else {
        groupId = static_cast<uint32_t>(m_ParentGroups.size());
        m_ParentGroups.push_back({entry.parentDir, parentNormScratch});
        groupCounts.push_back(0);
        groupLookup.emplace(parentNormScratch, groupId);
      }
      lastParentRaw = std::move(entry.parentDir);
      lastGroupId   = groupId;
      hasLastGroup  = true;
    }

    PreparedEntry p;
    p.parentGroupId = groupId;
    p.realLeaf      = std::move(entry.realLeaf);
    normalizeKeyInto(p.realLeaf, p.realLeafNormKey);

    if (!entry.virtualName.empty() && entry.virtualName != p.realLeaf) {
      p.virtualName = std::move(entry.virtualName);
      normalizeKeyInto(p.virtualName, virtualNormScratch);
      if (virtualNormScratch != p.realLeafNormKey) {
        p.effectiveNormKey = std::move(virtualNormScratch);
        virtualNormScratch.clear();
      }
    }

    if (shadowVirtualNames) {
      const std::wstring_view effKey = effectiveKey(p);
      if (!effKey.empty() && m_ShadowedFiles.find(effKey) == m_ShadowedFiles.end()) {
        m_ShadowedFiles.emplace(effKey);
      }
    }

    ++groupCounts[groupId];
    tempEntries.push_back(std::move(p));
  }

  // O(N + G log G) deterministic counting-sort grouping by normalized parent key,
  // preserving relative entry order within each parent directory group.
  const size_t numGroups = m_ParentGroups.size();
  std::vector<uint32_t> order(numGroups);
  std::iota(order.begin(), order.end(), 0u);
  std::sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
    return m_ParentGroups[a].normParentKey < m_ParentGroups[b].normParentKey;
  });

  std::vector<size_t> offsets(numGroups, 0);
  size_t cursor = 0;
  for (uint32_t gid : order) {
    offsets[gid] = cursor;
    cursor += groupCounts[gid];
  }

  m_Entries.resize(tempEntries.size());
  for (auto& e : tempEntries) {
    m_Entries[offsets[e.parentGroupId]++] = std::move(e);
  }
}

void VirtualDirectoryEnumerator::setSkipFilters(
    std::vector<std::wstring> skipSuffixes, std::vector<std::wstring> skipDirectories)
{
  m_SkipSuffixes.clear();
  m_SkipSuffixes.reserve(skipSuffixes.size());
  for (const auto& suffix : skipSuffixes) {
    if (!suffix.empty()) {
      std::wstring norm;
      normalizeKeyInto(suffix, norm);
      m_SkipSuffixes.push_back(std::move(norm));
    }
  }
  m_SkipDirectories.clear();
  m_SkipDirectories.reserve(skipDirectories.size());
  for (const auto& dir : skipDirectories) {
    if (!dir.empty()) {
      std::wstring norm;
      normalizeKeyInto(dir, norm);
      m_SkipDirectories.push_back(std::move(norm));
    }
  }
}

void VirtualDirectoryEnumerator::restart(bool clearSeenFiles)
{
  closeCachedDirHandle();
  m_NextIndex = 0;
  m_PendingSlices.clear();
  m_PendingBytes.clear();
  m_PendingCursor = 0;
  m_EmittedVirtualFiles.clear();
  if (clearSeenFiles) {
    m_SeenFiles.clear();
    m_ShadowedFiles.clear();
  }
}

void VirtualDirectoryEnumerator::reset()
{
  closeCachedDirHandle();
  m_ParentGroups.clear();
  m_Entries.clear();
  m_NextIndex        = 0;
  m_SelectivePattern = false;
  m_PendingSlices.clear();
  m_PendingBytes.clear();
  m_PendingCursor = 0;
  m_SeenFiles.clear();
  m_ShadowedFiles.clear();
  m_EmittedVirtualFiles.clear();
  m_SkipSuffixes.clear();
  m_SkipDirectories.clear();
}

bool VirtualDirectoryEnumerator::markSeen(std::wstring_view fileName)
{
  if (fileName.empty()) {
    return false;
  }
  const std::wstring key = normalizeKey(fileName);
  if (m_SeenFiles.find(key) != m_SeenFiles.end()) {
    return false;
  }
  return m_SeenFiles.insert(key).second;
}

void VirtualDirectoryEnumerator::markShadowed(std::wstring_view fileName)
{
  if (fileName.empty()) {
    return;
  }
  const std::wstring key = normalizeKey(fileName);
  if (m_ShadowedFiles.find(key) == m_ShadowedFiles.end()) {
    m_ShadowedFiles.insert(key);
  }
}

bool VirtualDirectoryEnumerator::hasSeen(std::wstring_view fileName) const
{
  if (fileName.empty()) {
    return false;
  }
  std::wstring key;
  normalizeKeyInto(fileName, key);
  return m_SeenFiles.find(std::wstring_view(key)) != m_SeenFiles.end();
}

ULONG VirtualDirectoryEnumerator::filterAndCompactRealBuffer(
    PVOID buffer, ULONG bytesReturned, FILE_INFORMATION_CLASS infoClass)
{
  if (buffer == nullptr || bytesReturned == 0) {
    return 0;
  }

  const size_t headerSize = GetFileInformationFixedHeaderSize(infoClass);
  if (headerSize == 0 || !hasNextEntryOffset(infoClass)) {
    return bytesReturned;
  }

  uint8_t* base        = static_cast<uint8_t*>(buffer);
  ULONG readPos        = 0;
  ULONG writePos       = 0;
  ULONG lastKeptOffset = 0;
  bool hasKept         = false;
  std::wstring normScratch;

  while (readPos < bytesReturned) {
    if (static_cast<size_t>(bytesReturned - readPos) < headerSize) {
      break;
    }

    uint8_t* cur     = base + readPos;
    ULONG nextOffset = 0;
    std::memcpy(&nextOffset, cur, sizeof(ULONG));
    ULONG nameBytes = 0;
    if (!GetFileInformationNameLengthBytes(infoClass, cur, nameBytes)) {
      break;
    }

    if (static_cast<size_t>(nameBytes) >
        static_cast<size_t>(bytesReturned - readPos) - headerSize) {
      break;
    }

    const ULONG entrySpan = (nextOffset == 0 || nextOffset > bytesReturned - readPos)
                                ? (bytesReturned - readPos)
                                : nextOffset;
    const size_t entryRawSize = headerSize + nameBytes;

    bool keep = true;
    if (nameBytes > 0) {
      const std::wstring_view rawName(reinterpret_cast<const WCHAR*>(cur + headerSize),
                                      nameBytes / sizeof(WCHAR));
      normalizeKeyInto(rawName, normScratch);
      const std::wstring_view key(normScratch);
      if (!m_ShadowedFiles.empty() &&
          m_ShadowedFiles.find(key) != m_ShadowedFiles.end()) {
        keep = false;
      } else if (hasSkipFilters()) {
        ULONG entryAttrs    = 0;
        const bool hasAttrs = GetFileInformationAttributes(infoClass, cur, entryAttrs);
        const bool isDir = hasAttrs && ((entryAttrs & FILE_ATTRIBUTE_DIRECTORY) != 0);
        const bool checkFile = !hasAttrs || !isDir;
        const bool checkDir  = !hasAttrs || isDir;

        if (checkFile) {
          for (const auto& suffix : m_SkipSuffixes) {
            if (key.size() >= suffix.size() && key.ends_with(suffix)) {
              keep = false;
              break;
            }
          }
        }
        if (keep && checkDir) {
          for (const auto& dir : m_SkipDirectories) {
            if (key == dir) {
              keep = false;
              break;
            }
          }
        }
      }
      if (keep) {
        if (m_SeenFiles.find(key) != m_SeenFiles.end()) {
          keep = false;
        } else {
          m_SeenFiles.emplace(normScratch);
        }
      }
    }

    if (keep) {
      const ULONG alignedWrite =
          hasKept ? static_cast<ULONG>(FileInformationBufferWriter::alignUp8(writePos))
                  : 0;
      if (alignedWrite != readPos) {
        if (alignedWrite > writePos) {
          std::memset(base + writePos, 0, alignedWrite - writePos);
        }
        std::memmove(base + alignedWrite, cur, entryRawSize);
      }
      if (hasKept) {
        SetFileInformationOffset(infoClass, base + lastKeptOffset,
                                 alignedWrite - lastKeptOffset);
      }
      lastKeptOffset = alignedWrite;
      writePos       = alignedWrite + static_cast<ULONG>(entryRawSize);
      hasKept        = true;
    }

    if (nextOffset == 0) {
      break;
    }
    readPos += entrySpan;
  }

  if (hasKept) {
    SetFileInformationOffset(infoClass, base + lastKeptOffset, 0);
  }
  if (writePos < bytesReturned) {
    std::memset(base + writePos, 0, bytesReturned - writePos);
  }

  return writePos;
}

NTSTATUS VirtualDirectoryEnumerator::fillBuffer(FileInformationBufferWriter& writer,
                                                bool returnSingleEntry)
{
  const ULONG startCount = writer.entryCount();

  auto recordEmitted = [&](std::wstring_view effKey) {
    if (!effKey.empty()) {
      if (m_EmittedVirtualFiles.empty() && !m_Entries.empty()) {
        m_EmittedVirtualFiles.reserve(m_Entries.size());
      }
      if (m_EmittedVirtualFiles.find(effKey) == m_EmittedVirtualFiles.end()) {
        m_EmittedVirtualFiles.emplace(effKey);
      }
      if (m_SeenFiles.find(effKey) == m_SeenFiles.end()) {
        m_SeenFiles.emplace(effKey);
      }
    }
  };

  auto releaseDrainedSlab = [&]() {
    m_PendingSlices.clear();
    m_PendingBytes.clear();
    m_PendingCursor = 0;
    if (m_PendingBytes.capacity() > kPendingShrinkBytes) {
      m_PendingBytes.shrink_to_fit();
    }
  };

  // 1. Drain any buffered slices left over from a prior bulk scan.
  while (m_PendingCursor < m_PendingSlices.size()) {
    if (returnSingleEntry && writer.entryCount() > startCount) {
      writer.finalize();
      return STATUS_SUCCESS;
    }

    const PendingSlice& slice = m_PendingSlices[m_PendingCursor];
    if (slice.infoClass != writer.infoClass()) {
      ++m_PendingCursor;
      continue;
    }

    const PreparedEntry& entry     = m_Entries[slice.entryIndex];
    const std::wstring_view effKey = effectiveKey(entry);
    if (!effKey.empty() &&
        m_EmittedVirtualFiles.find(effKey) != m_EmittedVirtualFiles.end()) {
      ++m_PendingCursor;
      continue;
    }

    const NTSTATUS appendStatus = writer.appendEntry(
        m_PendingBytes.data() + slice.byteOffset, slice.byteLen, entry.virtualName);
    if (appendStatus != STATUS_SUCCESS) {
      if (writer.entryCount() > startCount) {
        writer.finalize();
        return STATUS_SUCCESS;
      }
      return appendStatus;
    }

    recordEmitted(effKey);
    ++m_PendingCursor;
  }
  if (!m_PendingSlices.empty()) {
    releaseDrainedSlab();
  }

  // 2. Process remaining entries, using bulk 64 KiB scans for runs >=
  // kBulkScanThreshold
  //    (2+) sharing the same parent directory (1 open + 1 bulk scan vs N opens on
  //    NTFS).
  const size_t headerSize     = GetFileInformationFixedHeaderSize(writer.infoClass());
  const bool bulkClassAllowed = hasNextEntryOffset(writer.infoClass());
  std::wstring normScratch;

  while (m_NextIndex < m_Entries.size()) {
    if (returnSingleEntry && writer.entryCount() > startCount) {
      break;
    }

    const uint32_t runGroupId = m_Entries[m_NextIndex].parentGroupId;
    size_t runEnd             = m_NextIndex + 1;
    while (runEnd < m_Entries.size() && m_Entries[runEnd].parentGroupId == runGroupId) {
      ++runEnd;
    }

    const size_t runLen = runEnd - m_NextIndex;
    const size_t bulkThreshold =
        m_SelectivePattern ? kSelectiveBulkScanThreshold : kBulkScanThreshold;
    bool allBulkEligible =
        (runLen >= bulkThreshold && headerSize > 0 && bulkClassAllowed);
    if (allBulkEligible) {
      for (size_t i = m_NextIndex; i < runEnd; ++i) {
        if (m_Entries[i].realLeafNormKey.empty() || m_Entries[i].realLeaf == L".") {
          allBulkEligible = false;
          break;
        }
      }
    }

    if (allBulkEligible) {
      std::unordered_map<std::wstring_view, WantedSlot> wanted;
      wanted.reserve(runLen);
      for (size_t i = m_NextIndex; i < runEnd; ++i) {
        const PreparedEntry& e         = m_Entries[i];
        const std::wstring_view effKey = effectiveKey(e);
        if (!effKey.empty() &&
            m_EmittedVirtualFiles.find(effKey) != m_EmittedVirtualFiles.end()) {
          continue;
        }
        auto [it, inserted] =
            wanted.try_emplace(std::wstring_view(e.realLeafNormKey), WantedSlot{i, {}});
        if (!inserted) {
          it->second.extras.push_back(i);
        }
      }

      const ParentGroup& group = m_ParentGroups[runGroupId];
      m_NextIndex              = runEnd;

      if (wanted.empty()) {
        continue;
      }

      HANDLE dirHandle = ensureDirectoryHandle(group.parentDir, group.normParentKey);
      if (dirHandle == INVALID_HANDLE_VALUE || dirHandle == nullptr) {
        continue;
      }

      BulkBufferLease bulkBuffer(kBulkBufferSize);
      if (bulkBuffer.data() == nullptr) {
        // Memory pressure fallback: unwind m_NextIndex and process via single-entry
        // path.
        m_NextIndex = runEnd - runLen;
        closeCachedDirHandle();
      } else {
        bool firstQuery       = true;
        bool buffering        = false;
        NTSTATUS pendingError = STATUS_SUCCESS;

        while (!wanted.empty()) {
          ULONG_PTR bytesReturned = 0;
          const NTSTATUS qStatus =
              m_QueryFn(dirHandle, bulkBuffer.data(),
                        static_cast<ULONG>(bulkBuffer.size()), writer.infoClass(),
                        FALSE, nullptr, firstQuery ? TRUE : FALSE, bytesReturned);
          firstQuery = false;

          if (qStatus != STATUS_SUCCESS || bytesReturned == 0) {
            break;
          }

          const uint8_t* base = bulkBuffer.data();
          const ULONG total   = static_cast<ULONG>(bytesReturned);
          ULONG readPos       = 0;

          while (readPos < total && !wanted.empty()) {
            if (static_cast<size_t>(total - readPos) < headerSize) {
              break;
            }

            const uint8_t* cur = base + readPos;
            ULONG nextOffset   = 0;
            std::memcpy(&nextOffset, cur, sizeof(ULONG));
            ULONG nameBytes = 0;
            if (!GetFileInformationNameLengthBytes(writer.infoClass(), cur,
                                                   nameBytes)) {
              break;
            }

            if (static_cast<size_t>(nameBytes) >
                static_cast<size_t>(total - readPos) - headerSize) {
              break;
            }

            const ULONG entryRawSize = static_cast<ULONG>(headerSize + nameBytes);
            const ULONG entrySpan    = (nextOffset == 0 || nextOffset > total - readPos)
                                           ? (total - readPos)
                                           : nextOffset;

            const std::wstring_view rawName(
                reinterpret_cast<const WCHAR*>(cur + headerSize),
                nameBytes / sizeof(WCHAR));
            normalizeKeyInto(rawName, normScratch);

            auto matchIt = wanted.find(std::wstring_view(normScratch));
            if (matchIt != wanted.end()) {
              auto emitOne = [&](size_t idx) {
                const PreparedEntry& entry     = m_Entries[idx];
                const std::wstring_view effKey = effectiveKey(entry);
                if (!effKey.empty() &&
                    m_EmittedVirtualFiles.find(effKey) != m_EmittedVirtualFiles.end()) {
                  return;
                }

                if (!buffering &&
                    !(returnSingleEntry && writer.entryCount() > startCount)) {
                  const NTSTATUS appendStatus =
                      writer.appendEntry(cur, entryRawSize, entry.virtualName);
                  if (appendStatus == STATUS_SUCCESS) {
                    recordEmitted(effKey);
                    return;
                  }
                  if (writer.entryCount() == startCount) {
                    pendingError = appendStatus;
                  }
                  buffering = true;
                }

                const size_t alignedOffset =
                    FileInformationBufferWriter::alignUp8(m_PendingBytes.size());
                if (alignedOffset <=
                    static_cast<size_t>(std::numeric_limits<uint32_t>::max()) -
                        entryRawSize) {
                  if (alignedOffset > m_PendingBytes.size()) {
                    m_PendingBytes.resize(alignedOffset, 0);
                  }
                  const uint32_t sliceOffset = static_cast<uint32_t>(alignedOffset);
                  m_PendingBytes.insert(m_PendingBytes.end(), cur, cur + entryRawSize);
                  m_PendingSlices.push_back({sliceOffset, entryRawSize,
                                             static_cast<uint32_t>(idx),
                                             writer.infoClass()});
                }
              };

              emitOne(matchIt->second.first);
              for (size_t extraIdx : matchIt->second.extras) {
                emitOne(extraIdx);
              }
              wanted.erase(matchIt);
            }

            if (nextOffset == 0) {
              break;
            }
            readPos += entrySpan;
          }
        }

        // Close directory handle immediately once the bulk run completes so no
        // mod directory stays pinned open between runs.
        closeCachedDirHandle();

        if (buffering) {
          if (writer.entryCount() > startCount) {
            writer.finalize();
            return STATUS_SUCCESS;
          }
          return pendingError != STATUS_SUCCESS ? pendingError : STATUS_BUFFER_OVERFLOW;
        }

        continue;
      }
    }

    // Single-entry or non-bulk-eligible run: query using pre-split metadata.
    // On NTFS, NtQueryDirectoryFile latches FileName into the handle's CCB on
    // the first query and ignores subsequent FileName changes even with
    // RestartScan==TRUE, so NEVER reuse m_CachedDirHandle across patterns.
    const PreparedEntry& entry     = m_Entries[m_NextIndex];
    const std::wstring_view effKey = effectiveKey(entry);
    if (!effKey.empty() &&
        m_EmittedVirtualFiles.find(effKey) != m_EmittedVirtualFiles.end()) {
      ++m_NextIndex;
      continue;
    }

    closeCachedDirHandle();
    const std::wstring openPath =
        ensureLongPathPrefix(m_ParentGroups[entry.parentGroupId].parentDir);
    HANDLE dirHandle = m_OpenFn(openPath);
    if (dirHandle == INVALID_HANDLE_VALUE || dirHandle == nullptr) {
      ++m_NextIndex;
      continue;
    }

    UNICODE_STRING pattern = {};
    PUNICODE_STRING patPtr = nullptr;
    if (!entry.realLeaf.empty() && entry.realLeaf != L".") {
      const size_t byteLen = entry.realLeaf.size() * sizeof(WCHAR);
      if (byteLen <= std::numeric_limits<USHORT>::max()) {
        pattern.Buffer        = const_cast<PWSTR>(entry.realLeaf.data());
        pattern.Length        = static_cast<USHORT>(byteLen);
        pattern.MaximumLength = static_cast<USHORT>(byteLen);
        patPtr                = &pattern;
      }
    }

    if (m_ScratchBuffer.size() < kScratchBufferSize) {
      m_ScratchBuffer.resize(kScratchBufferSize);
    }

    ULONG_PTR bytesReturned = 0;
    NTSTATUS qStatus = m_QueryFn(dirHandle, m_ScratchBuffer.data(),
                                 static_cast<ULONG>(m_ScratchBuffer.size()),
                                 writer.infoClass(), TRUE, patPtr, TRUE, bytesReturned);

    // Grow scratch buffer if a single record (very long filename) didn't fit.
    if ((qStatus == STATUS_BUFFER_OVERFLOW || qStatus == STATUS_INFO_LENGTH_MISMATCH) &&
        m_ScratchBuffer.size() < 65536) {
      m_ScratchBuffer.resize(65536);
      bytesReturned = 0;
      qStatus       = m_QueryFn(dirHandle, m_ScratchBuffer.data(),
                                static_cast<ULONG>(m_ScratchBuffer.size()),
                                writer.infoClass(), TRUE, patPtr, TRUE, bytesReturned);
    }

    if (m_CloseFn) {
      m_CloseFn(dirHandle);
    }

    if (qStatus != STATUS_SUCCESS || bytesReturned == 0) {
      // Entry missing or unreadable on disk — skip and continue to next virtual entry.
      ++m_NextIndex;
      continue;
    }

    const NTSTATUS appendStatus = writer.appendEntry(
        m_ScratchBuffer.data(), static_cast<ULONG>(bytesReturned), entry.virtualName);
    if (appendStatus != STATUS_SUCCESS) {
      if (writer.entryCount() > startCount) {
        // Buffer filled up after writing at least one entry; preserve m_NextIndex
        // for the next query call.
        writer.finalize();
        return STATUS_SUCCESS;
      }
      // Writer was empty and could not fit even the first entry; preserve m_NextIndex
      // so the caller can retry with a larger buffer.
      return appendStatus;
    }

    recordEmitted(effKey);
    ++m_NextIndex;
  }

  // Release parent directory handle immediately once enumeration completes
  // so no mod directories remain pinned open.
  if (m_NextIndex >= m_Entries.size()) {
    closeCachedDirHandle();
  }

  if (writer.entryCount() > startCount) {
    writer.finalize();
    return STATUS_SUCCESS;
  }
  return STATUS_NO_MORE_FILES;
}

std::wstring VirtualDirectoryEnumerator::normalizeKey(std::wstring_view name)
{
  std::wstring out;
  normalizeKeyInto(name, out);
  return out;
}

HANDLE VirtualDirectoryEnumerator::ensureDirectoryHandle(const std::wstring& parentDir)
{
  return ensureDirectoryHandle(parentDir, normalizeKey(parentDir));
}

HANDLE VirtualDirectoryEnumerator::ensureDirectoryHandle(const std::wstring& parentDir,
                                                         const std::wstring& key)
{
  if (m_CachedDirHandle != INVALID_HANDLE_VALUE && m_CachedNormKey == key) {
    return m_CachedDirHandle;
  }

  closeCachedDirHandle();
  const std::wstring openPath = ensureLongPathPrefix(parentDir);
  HANDLE opened               = m_OpenFn(openPath);
  if (opened == nullptr || opened == INVALID_HANDLE_VALUE) {
    return INVALID_HANDLE_VALUE;
  }
  m_CachedNormKey   = key;
  m_CachedDirHandle = opened;
  return opened;
}

void VirtualDirectoryEnumerator::closeCachedDirHandle() noexcept
{
  if (m_CachedDirHandle != INVALID_HANDLE_VALUE) {
    if (m_CloseFn) {
      m_CloseFn(m_CachedDirHandle);
    }
    m_CachedDirHandle = INVALID_HANDLE_VALUE;
  }
  m_CachedNormKey.clear();
}

std::wstring VirtualDirectoryEnumerator::extractParentDir(const std::wstring& path)
{
  const size_t pos = path.find_last_of(L"\\/");
  if (pos == std::wstring::npos) {
    return L".";
  }
  // Preserve drive root slash (e.g. "C:\")
  if (pos == 2 && path.size() >= 3 && path[1] == L':') {
    return path.substr(0, 3);
  }
  if (pos == 0) {
    return path.substr(0, 1);
  }
  return path.substr(0, pos);
}

std::wstring VirtualDirectoryEnumerator::extractFileName(const std::wstring& path)
{
  const size_t pos = path.find_last_of(L"\\/");
  if (pos == std::wstring::npos) {
    return path;
  }
  return path.substr(pos + 1);
}

std::wstring VirtualDirectoryEnumerator::ensureLongPathPrefix(const std::wstring& dir)
{
  if (dir.length() >= MAX_PATH && dir.compare(0, 4, LR"(\\?\)") != 0 &&
      dir.compare(0, 4, LR"(\??\)") != 0) {
    return LR"(\\?\)" + dir;
  }
  return dir;
}

}  // namespace usvfs
