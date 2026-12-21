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

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include <ntdll_declarations.h>
#include <windows_sane.h>

namespace usvfs
{

struct WStringViewHash
{
  using is_transparent = void;

  size_t operator()(std::wstring_view sv) const noexcept
  {
#if defined(_WIN64)
    size_t h = 14695981039346656037ULL;
    for (wchar_t ch : sv) {
      h ^= static_cast<size_t>(static_cast<uint16_t>(ch));
      h *= 1099511628211ULL;
    }
    return h;
#else
    size_t h = 2166136261U;
    for (wchar_t ch : sv) {
      h ^= static_cast<size_t>(static_cast<uint16_t>(ch));
      h *= 16777619U;
    }
    return h;
#endif
  }
};

struct WStringViewEqual
{
  using is_transparent = void;

  bool operator()(std::wstring_view a, std::wstring_view b) const noexcept
  {
    return a == b;
  }
};

using NormalizedKeySet =
    std::unordered_set<std::wstring, WStringViewHash, WStringViewEqual>;

/**
 * @brief Safely packs variable-length FILE_*_DIR_INFORMATION records into a
 *        caller-supplied output buffer with checked byte-length math, 8-byte
 *        alignment, and accurate NextEntryOffset chaining.
 */
class FileInformationBufferWriter
{
public:
  FileInformationBufferWriter(PVOID buffer, ULONG capacity,
                              FILE_INFORMATION_CLASS infoClass) noexcept;

  /**
   * @brief Append one directory entry copied from `sourceEntry` (which must
   *        contain at least `sourceBytes` readable bytes). If `overrideName`
   *        is non-empty, replaces FileName (updating FileNameLength in bytes
   *        and clearing ShortName/ShortNameLength when present).
   *
   * @return STATUS_SUCCESS on append,
   *         STATUS_INFO_LENGTH_MISMATCH if buffer is empty and smaller than
   *         the fixed header size for `infoClass`,
   *         STATUS_BUFFER_OVERFLOW if the entry does not fit in remaining space.
   */
  NTSTATUS appendEntry(LPCVOID sourceEntry, ULONG sourceBytes,
                       std::wstring_view overrideName = {});

  /**
   * @brief Ensures the last written entry has NextEntryOffset == 0.
   */
  void finalize() noexcept;

  ULONG bytesWritten() const noexcept { return m_Written; }
  ULONG entryCount() const noexcept { return m_EntryCount; }
  ULONG remaining() const noexcept
  {
    return m_Written <= m_Capacity ? m_Capacity - m_Written : 0;
  }
  bool empty() const noexcept { return m_EntryCount == 0; }
  FILE_INFORMATION_CLASS infoClass() const noexcept { return m_InfoClass; }

  static constexpr size_t alignUp8(size_t n) noexcept { return (n + 7u) & ~size_t{7u}; }

private:
  uint8_t* m_Buffer;
  ULONG m_Capacity;
  FILE_INFORMATION_CLASS m_InfoClass;
  size_t m_HeaderSize;
  ULONG m_Written{0};
  ULONG m_LastEntryOffset{0};
  ULONG m_EntryCount{0};
};

struct VirtualDirectoryEntry
{
  /// Full path on disk to the real file or directory.
  std::wstring realPath;
  /// Virtual filename (leaf only) exposed in the enumerated directory.
  /// Empty when merging a directory's contents directly.
  std::wstring virtualName;
};

struct PreSplitDirectoryEntry
{
  std::wstring parentDir;
  std::wstring realLeaf;
  std::wstring virtualName;
};

using DirectoryQueryFn = std::function<NTSTATUS(
    HANDLE dirHandle, PVOID buffer, ULONG bufferSize, FILE_INFORMATION_CLASS infoClass,
    BOOLEAN returnSingleEntry, PUNICODE_STRING fileName, BOOLEAN restartScan,
    ULONG_PTR& bytesReturned)>;

using DirectoryOpenFn  = std::function<HANDLE(const std::wstring& dirPath)>;
using DirectoryCloseFn = std::function<void(HANDLE dirHandle)>;

/**
 * @brief Decoupled, unit-testable enumerator for virtual directory entries.
 *
 * Groups pending virtual entries by parent real directory path so consecutive
 * entries reuse a single directory HANDLE (RAII-closed on switch, reset, or
 * destruction). Deduplicates entries case-insensitively and batch-packs
 * results into caller buffers via FileInformationBufferWriter.
 */
class VirtualDirectoryEnumerator
{
public:
  explicit VirtualDirectoryEnumerator(DirectoryQueryFn queryFn = {},
                                      DirectoryOpenFn openFn   = {},
                                      DirectoryCloseFn closeFn = {});
  ~VirtualDirectoryEnumerator();

  VirtualDirectoryEnumerator(const VirtualDirectoryEnumerator&)            = delete;
  VirtualDirectoryEnumerator& operator=(const VirtualDirectoryEnumerator&) = delete;
  VirtualDirectoryEnumerator(VirtualDirectoryEnumerator&& other) noexcept;
  VirtualDirectoryEnumerator& operator=(VirtualDirectoryEnumerator&& other) noexcept;

  /**
   * @brief Sets the pending virtual entries and groups them by parent real
   *        directory path (case-insensitive) to maximize directory HANDLE reuse.
   */
  void setEntries(std::vector<VirtualDirectoryEntry> entries);

  /**
   * @brief Sets pre-split virtual entries directly without path splitting.
   *        When `shadowVirtualNames` is true, records each effective virtual
   *        name in the shadowed set without a separate normalization pass.
   */
  void setPreSplitEntries(std::vector<PreSplitDirectoryEntry> entries,
                          bool shadowVirtualNames = true,
                          bool selectivePattern   = false);

  bool hasShadowedFiles() const noexcept { return !m_ShadowedFiles.empty(); }

  void setSkipFilters(std::vector<std::wstring> skipSuffixes,
                      std::vector<std::wstring> skipDirectories);
  bool hasSkipFilters() const noexcept
  {
    return !m_SkipSuffixes.empty() || !m_SkipDirectories.empty();
  }

  /**
   * @brief Resets cursor to the start of the virtual entry list (SL_RESTART_SCAN).
   */
  void restart(bool clearSeenFiles = true);

  /**
   * @brief Clears all pending entries, deduplication sets, and closes any cached
   *        directory handle.
   */
  void reset();

  /**
   * @brief Marks a real filename as already seen (case-insensitive).
   * @return true if newly inserted, false if already seen.
   */
  bool markSeen(std::wstring_view fileName);

  /**
   * @brief Marks a virtual filename as shadowing any real file with the same
   *        name (case-insensitive) without suppressing the virtual entry itself.
   */
  void markShadowed(std::wstring_view fileName);

  bool hasSeen(std::wstring_view fileName) const;

  /**
   * @brief Filters and compacts a real-directory NtQueryDirectoryFile buffer
   *        in place, dropping entries already in `seenFiles` or `shadowedFiles`
   *        and recording newly kept real filenames in `seenFiles`.
   *
   * @return New valid byte length in `buffer`.
   */
  ULONG filterAndCompactRealBuffer(PVOID buffer, ULONG bytesReturned,
                                   FILE_INFORMATION_CLASS infoClass);

  /**
   * @brief Batch-packs pending virtual entries into `writer` until exhausted,
   *        out of buffer space, or (when `returnSingleEntry` is true) one entry
   *        has been written.
   *
   * @return STATUS_SUCCESS if at least one entry was written,
   *         STATUS_NO_MORE_FILES if no pending virtual entries remain,
   *         STATUS_BUFFER_OVERFLOW / STATUS_INFO_LENGTH_MISMATCH if the writer
   *         was empty and the very first entry did not fit (entry is preserved
   *         for retry with a larger buffer).
   */
  NTSTATUS fillBuffer(FileInformationBufferWriter& writer, bool returnSingleEntry);

  bool hasPendingEntries() const noexcept
  {
    return m_NextIndex < m_Entries.size() || m_PendingCursor < m_PendingSlices.size();
  }
  size_t pendingCount() const noexcept
  {
    const size_t remaining =
        m_NextIndex < m_Entries.size() ? m_Entries.size() - m_NextIndex : 0;
    const size_t pending = m_PendingCursor < m_PendingSlices.size()
                               ? m_PendingSlices.size() - m_PendingCursor
                               : 0;
    return remaining + pending;
  }

  static std::wstring normalizeKey(std::wstring_view name);

  void setQueryFunction(DirectoryQueryFn queryFn)
  {
    if (queryFn) {
      m_QueryFn = std::move(queryFn);
    }
  }

  void setIoCallbacks(DirectoryQueryFn queryFn, DirectoryOpenFn openFn,
                      DirectoryCloseFn closeFn)
  {
    if (queryFn) {
      m_QueryFn = std::move(queryFn);
    }
    if (openFn) {
      m_OpenFn = std::move(openFn);
    }
    if (closeFn) {
      m_CloseFn = std::move(closeFn);
    }
  }

private:
  struct ParentGroup
  {
    std::wstring parentDir;
    std::wstring normParentKey;
  };

  struct PreparedEntry
  {
    uint32_t parentGroupId{0};
    std::wstring realLeaf;
    std::wstring realLeafNormKey;
    std::wstring virtualName;  // Empty when identical to realLeaf (skips replaceName!)
    std::wstring effectiveNormKey;  // Empty when same as realLeafNormKey!
  };

  struct PendingSlice
  {
    uint32_t byteOffset{0};
    uint32_t byteLen{0};
    uint32_t entryIndex{0};
    FILE_INFORMATION_CLASS infoClass{FileBothDirectoryInformation};
  };

  static std::wstring_view effectiveKey(const PreparedEntry& e) noexcept
  {
    return e.effectiveNormKey.empty() ? std::wstring_view(e.realLeafNormKey)
                                      : std::wstring_view(e.effectiveNormKey);
  }

  HANDLE ensureDirectoryHandle(const std::wstring& parentDir);
  HANDLE ensureDirectoryHandle(const std::wstring& parentDir,
                               const std::wstring& normKey);
  void closeCachedDirHandle() noexcept;

  static std::wstring extractParentDir(const std::wstring& path);
  static std::wstring extractFileName(const std::wstring& path);
  static std::wstring ensureLongPathPrefix(const std::wstring& dir);

  static constexpr size_t kScratchBufferSize          = 4096;
  static constexpr size_t kBulkBufferSize             = 65536;
  static constexpr size_t kBulkScanThreshold          = 2;
  static constexpr size_t kSelectiveBulkScanThreshold = 16;
  static constexpr size_t kPendingShrinkBytes         = 256 * 1024;

  DirectoryQueryFn m_QueryFn;
  DirectoryOpenFn m_OpenFn;
  DirectoryCloseFn m_CloseFn;

  std::vector<ParentGroup> m_ParentGroups;
  std::vector<PreparedEntry> m_Entries;
  size_t m_NextIndex{0};
  bool m_SelectivePattern{false};
  std::vector<uint8_t> m_PendingBytes;
  std::vector<PendingSlice> m_PendingSlices;
  size_t m_PendingCursor{0};

  // Single-slot handle: setPreSplitEntries() groups contiguously by parent
  // directory, and fillBuffer() closes immediately once the run finishes so no
  // mod directories remain pinned open.
  std::wstring m_CachedNormKey;
  HANDLE m_CachedDirHandle{INVALID_HANDLE_VALUE};

  NormalizedKeySet m_SeenFiles;
  NormalizedKeySet m_ShadowedFiles;
  NormalizedKeySet m_EmittedVirtualFiles;
  std::vector<std::wstring> m_SkipSuffixes;
  std::vector<std::wstring> m_SkipDirectories;
  std::vector<uint8_t> m_ScratchBuffer;
};

}  // namespace usvfs
