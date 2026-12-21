#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

#include <gtest/gtest.h>

#include <directory_enumerator.h>
#include <hooks/file_information_utils.h>

namespace
{

using usvfs::FileInformationBufferWriter;
using usvfs::VirtualDirectoryEntry;
using usvfs::VirtualDirectoryEnumerator;

std::vector<uint8_t> makeBothDirRecord(std::wstring_view name,
                                       std::wstring_view shortName = L"SHORT.TXT",
                                       ULONG nextOffset            = 0)
{
  const size_t headerSize = offsetof(FILE_BOTH_DIR_INFORMATION, FileName);
  const size_t nameBytes  = name.size() * sizeof(WCHAR);
  std::vector<uint8_t> buf(headerSize + nameBytes, 0);
  auto* info            = reinterpret_cast<FILE_BOTH_DIR_INFORMATION*>(buf.data());
  info->NextEntryOffset = nextOffset;
  info->FileAttributes  = FILE_ATTRIBUTE_NORMAL;
  info->FileNameLength  = static_cast<ULONG>(nameBytes);
  if (!shortName.empty()) {
    const size_t shortChars =
        std::min<size_t>(shortName.size(), std::size(info->ShortName));
    info->ShortNameLength = static_cast<CCHAR>(shortChars * sizeof(WCHAR));
    std::memcpy(info->ShortName, shortName.data(), shortChars * sizeof(WCHAR));
  }
  if (nameBytes > 0) {
    std::memcpy(info->FileName, name.data(), nameBytes);
  }
  return buf;
}

std::vector<uint8_t> packBulkRecords(const std::vector<std::wstring>& names)
{
  std::vector<uint8_t> out(65536, 0);
  FileInformationBufferWriter writer(out.data(), static_cast<ULONG>(out.size()),
                                     FileBothDirectoryInformation);
  for (const auto& name : names) {
    auto rec = makeBothDirRecord(name);
    EXPECT_EQ(STATUS_SUCCESS,
              writer.appendEntry(rec.data(), static_cast<ULONG>(rec.size())));
  }
  writer.finalize();
  out.resize(writer.bytesWritten());
  return out;
}

std::vector<std::wstring> readNamesFromBuffer(const uint8_t* buf, ULONG bytes)
{
  std::vector<std::wstring> names;
  ULONG pos = 0;
  while (pos < bytes) {
    const auto* info = reinterpret_cast<const FILE_BOTH_DIR_INFORMATION*>(buf + pos);
    names.emplace_back(info->FileName, info->FileNameLength / sizeof(WCHAR));
    if (info->NextEntryOffset == 0) {
      break;
    }
    EXPECT_EQ(0u, info->NextEntryOffset % 8u);
    pos += info->NextEntryOffset;
  }
  return names;
}

struct FakeDirEnv
{
  std::unordered_map<HANDLE, std::vector<std::wstring>> dirContents;
  std::unordered_map<std::wstring, HANDLE> dirHandles;
  int openCount     = 0;
  int closeCount    = 0;
  int queryCount    = 0;
  int bulkQueries   = 0;
  int singleQueries = 0;
  std::unordered_map<HANDLE, bool> scanDone;

  HANDLE open(const std::wstring& path)
  {
    ++openCount;
    auto it = dirHandles.find(path);
    return it != dirHandles.end() ? it->second : INVALID_HANDLE_VALUE;
  }

  void close(HANDLE) { ++closeCount; }

  NTSTATUS query(HANDLE dirHandle, PVOID buffer, ULONG bufferSize,
                 FILE_INFORMATION_CLASS infoClass, BOOLEAN returnSingleEntry,
                 PUNICODE_STRING fileName, BOOLEAN restartScan,
                 ULONG_PTR& bytesReturned)
  {
    ++queryCount;
    bytesReturned = 0;
    if (infoClass != FileBothDirectoryInformation) {
      return STATUS_INFO_LENGTH_MISMATCH;
    }
    auto it = dirContents.find(dirHandle);
    if (it == dirContents.end()) {
      return STATUS_NO_SUCH_FILE;
    }

    if (returnSingleEntry && fileName != nullptr) {
      ++singleQueries;
      const std::wstring target(fileName->Buffer, fileName->Length / sizeof(WCHAR));
      for (const auto& name : it->second) {
        if (_wcsicmp(name.c_str(), target.c_str()) == 0) {
          auto rec = makeBothDirRecord(name);
          if (rec.size() > bufferSize) {
            return STATUS_BUFFER_OVERFLOW;
          }
          std::memcpy(buffer, rec.data(), rec.size());
          bytesReturned = rec.size();
          return STATUS_SUCCESS;
        }
      }
      return STATUS_NO_SUCH_FILE;
    }

    ++bulkQueries;
    if (restartScan) {
      scanDone[dirHandle] = false;
    }
    if (scanDone[dirHandle]) {
      return STATUS_NO_MORE_FILES;
    }
    auto packed = packBulkRecords(it->second);
    if (packed.size() > bufferSize) {
      return STATUS_BUFFER_OVERFLOW;
    }
    std::memcpy(buffer, packed.data(), packed.size());
    bytesReturned       = packed.size();
    scanDone[dirHandle] = true;
    return STATUS_SUCCESS;
  }

  VirtualDirectoryEnumerator makeEnumerator()
  {
    return VirtualDirectoryEnumerator(
        [this](HANDLE h, PVOID buf, ULONG sz, FILE_INFORMATION_CLASS ic, BOOLEAN rse,
               PUNICODE_STRING fn, BOOLEAN rs, ULONG_PTR& ret) {
          return query(h, buf, sz, ic, rse, fn, rs, ret);
        },
        [this](const std::wstring& p) {
          return open(p);
        },
        [this](HANDLE h) {
          close(h);
        });
  }
};

}  // namespace

TEST(FileInformationBufferWriterTest, AlignmentOverrideShortNameNulAndOverflow)
{
  const size_t headerSize = offsetof(FILE_BOTH_DIR_INFORMATION, FileName);
  std::vector<uint8_t> smallBuf(headerSize - 1, 0);
  auto rec1 = makeBothDirRecord(L"a.txt", L"ATXT");
  {
    FileInformationBufferWriter smallWriter(smallBuf.data(),
                                            static_cast<ULONG>(smallBuf.size()),
                                            FileBothDirectoryInformation);
    EXPECT_EQ(STATUS_INFO_LENGTH_MISMATCH,
              smallWriter.appendEntry(rec1.data(), static_cast<ULONG>(rec1.size())));
  }

  // Exact room for 2 aligned entries + defensive NUL slack, not enough for 3rd.
  std::vector<uint8_t> buf(256, 0xCC);
  FileInformationBufferWriter writer(buf.data(), static_cast<ULONG>(buf.size()),
                                     FileBothDirectoryInformation);
  EXPECT_EQ(
      STATUS_SUCCESS,
      writer.appendEntry(rec1.data(), static_cast<ULONG>(rec1.size()), L"renamed.txt"));

  auto* first = reinterpret_cast<FILE_BOTH_DIR_INFORMATION*>(buf.data());
  EXPECT_EQ(0, first->ShortNameLength);
  EXPECT_EQ(L'\0', first->ShortName[0]);
  EXPECT_EQ(L"renamed.txt",
            std::wstring(first->FileName, first->FileNameLength / sizeof(WCHAR)));
  // Defensive NUL written right after FileName in slack space.
  EXPECT_EQ(L'\0', first->FileName[first->FileNameLength / sizeof(WCHAR)]);

  auto rec2 = makeBothDirRecord(L"b.esp");
  EXPECT_EQ(STATUS_SUCCESS,
            writer.appendEntry(rec2.data(), static_cast<ULONG>(rec2.size())));
  EXPECT_EQ(0u, first->NextEntryOffset % 8u);
  EXPECT_NE(0u, first->NextEntryOffset);

  std::wstring huge(200, L'x');
  auto rec3 = makeBothDirRecord(huge);
  EXPECT_EQ(STATUS_BUFFER_OVERFLOW,
            writer.appendEntry(rec3.data(), static_cast<ULONG>(rec3.size())));

  writer.finalize();
  auto names = readNamesFromBuffer(buf.data(), writer.bytesWritten());
  ASSERT_EQ(2u, names.size());
  EXPECT_EQ(L"renamed.txt", names[0]);
  EXPECT_EQ(L"b.esp", names[1]);
}

TEST(VirtualDirectoryEnumeratorTest, SingleEntryRunUsesPatternQueryAndTwoPlusUsesBulk)
{
  FakeDirEnv env;
  const HANDLE hSingle               = reinterpret_cast<HANDLE>(0x100);
  const HANDLE hSmall                = reinterpret_cast<HANDLE>(0x104);
  env.dirHandles[LR"(C:\modSingle)"] = hSingle;
  env.dirHandles[LR"(C:\modSmall)"]  = hSmall;

  env.dirContents[hSingle].push_back(L"solo.txt");
  std::vector<VirtualDirectoryEntry> entries;
  entries.push_back({LR"(C:\modSingle\solo.txt)", L"solo.txt"});
  for (int i = 0; i < 5; ++i) {
    std::wstring name = L"f" + std::to_wstring(i) + L".txt";
    env.dirContents[hSmall].push_back(name);
    entries.push_back({LR"(C:\modSmall\)" + name, name});
  }

  auto en = env.makeEnumerator();
  en.setEntries(std::move(entries));

  std::vector<uint8_t> out(4096, 0);
  FileInformationBufferWriter writer(out.data(), static_cast<ULONG>(out.size()),
                                     FileBothDirectoryInformation);
  EXPECT_EQ(STATUS_SUCCESS, en.fillBuffer(writer, false));
  EXPECT_EQ(1, env.singleQueries);  // solo entry uses targeted pattern query
  EXPECT_EQ(1, env.bulkQueries);    // 5-entry mod folder uses 1 bulk 64 KiB scan
  EXPECT_EQ(2, env.openCount);
  EXPECT_EQ(2, env.closeCount);
  EXPECT_EQ(6u, readNamesFromBuffer(out.data(), writer.bytesWritten()).size());
}

TEST(VirtualDirectoryEnumeratorTest, LargeRunUsesBulkScanAndHandlesAliases)
{
  FakeDirEnv env;
  const HANDLE hDir                = reinterpret_cast<HANDLE>(0x200);
  env.dirHandles[LR"(C:\modBulk)"] = hDir;

  std::vector<VirtualDirectoryEntry> entries;
  for (int i = 0; i < 20; ++i) {
    std::wstring name = L"file_" + std::to_wstring(i) + L".dds";
    env.dirContents[hDir].push_back(name);
    entries.push_back({LR"(C:\modBulk\)" + name, name});
  }
  // Add an alias pointing to an already-included real leaf.
  entries.push_back({LR"(C:\modBulk\file_0.dds)", L"alias_0.dds"});

  auto en = env.makeEnumerator();
  en.setEntries(std::move(entries));

  std::vector<uint8_t> out(8192, 0);
  FileInformationBufferWriter writer(out.data(), static_cast<ULONG>(out.size()),
                                     FileBothDirectoryInformation);
  EXPECT_EQ(STATUS_SUCCESS, en.fillBuffer(writer, false));
  EXPECT_EQ(0, env.singleQueries);
  EXPECT_EQ(1, env.bulkQueries);  // single bulk scan for all 21 entries
  EXPECT_EQ(1, env.openCount);
  EXPECT_EQ(1, env.closeCount);

  auto names = readNamesFromBuffer(out.data(), writer.bytesWritten());
  EXPECT_EQ(21u, names.size());

  // restart() re-emits all entries cleanly.
  en.restart(true);
  std::vector<uint8_t> out2(8192, 0);
  FileInformationBufferWriter writer2(out2.data(), static_cast<ULONG>(out2.size()),
                                      FileBothDirectoryInformation);
  EXPECT_EQ(STATUS_SUCCESS, en.fillBuffer(writer2, false));
  EXPECT_EQ(21u, readNamesFromBuffer(out2.data(), writer2.bytesWritten()).size());
}

TEST(VirtualDirectoryEnumeratorTest, BulkScanSingleEntryAndOverflowDrainWithoutRescan)
{
  FakeDirEnv env;
  const HANDLE hDir               = reinterpret_cast<HANDLE>(0x300);
  env.dirHandles[LR"(C:\modBig)"] = hDir;

  std::vector<VirtualDirectoryEntry> entries;
  for (int i = 0; i < 18; ++i) {
    std::wstring name = L"item_" + std::to_wstring(i) + L".nif";
    env.dirContents[hDir].push_back(name);
    entries.push_back({LR"(C:\modBig\)" + name, name});
  }

  auto en = env.makeEnumerator();
  en.setEntries(std::move(entries));

  // First call asks for a single entry; bulk scan buffers remaining 17 entries.
  std::vector<std::wstring> collected;
  std::vector<uint8_t> singleBuf(256, 0);
  {
    FileInformationBufferWriter writer(singleBuf.data(),
                                       static_cast<ULONG>(singleBuf.size()),
                                       FileBothDirectoryInformation);
    EXPECT_EQ(STATUS_SUCCESS, en.fillBuffer(writer, true));
    auto names = readNamesFromBuffer(singleBuf.data(), writer.bytesWritten());
    ASSERT_EQ(1u, names.size());
    collected.push_back(names[0]);
  }
  EXPECT_EQ(1, env.bulkQueries);

  // Subsequent small buffers overflow mid-batch and drain pending records without
  // issuing another bulk directory query.
  for (;;) {
    std::vector<uint8_t> chunk(260, 0);
    FileInformationBufferWriter writer(chunk.data(), static_cast<ULONG>(chunk.size()),
                                       FileBothDirectoryInformation);
    const NTSTATUS st = en.fillBuffer(writer, false);
    if (st == STATUS_NO_MORE_FILES) {
      break;
    }
    ASSERT_EQ(STATUS_SUCCESS, st);
    auto names = readNamesFromBuffer(chunk.data(), writer.bytesWritten());
    ASSERT_FALSE(names.empty());
    collected.insert(collected.end(), names.begin(), names.end());
  }

  EXPECT_EQ(1, env.bulkQueries);
  EXPECT_EQ(18u, collected.size());
}

TEST(VirtualDirectoryEnumeratorTest, FilterAndCompactRealBuffer)
{
  auto packed =
      packBulkRecords({L"keep1.txt", L"shadow.txt", L"seen.txt", L"keep2.txt"});

  VirtualDirectoryEnumerator en;
  en.markShadowed(L"SHADOW.TXT");
  en.markSeen(L"seen.txt");

  const ULONG newBytes = en.filterAndCompactRealBuffer(
      packed.data(), static_cast<ULONG>(packed.size()), FileBothDirectoryInformation);
  auto kept = readNamesFromBuffer(packed.data(), newBytes);
  ASSERT_EQ(2u, kept.size());
  EXPECT_EQ(L"keep1.txt", kept[0]);
  EXPECT_EQ(L"keep2.txt", kept[1]);
}

TEST(VirtualDirectoryEnumeratorTest, SmallRunEnforcesNtfsSingleTemplatePerHandle)
{
  // Simulates NTFS latching the first non-null FileName per directory HANDLE and
  // ignoring subsequent FileName changes even when RestartScan == TRUE, while
  // supporting FileName == nullptr bulk enumeration returning distinct metadata.
  std::unordered_map<HANDLE, std::wstring> latchedPattern;
  std::unordered_map<HANDLE, bool> bulkDone;
  const std::vector<std::pair<std::wstring, int64_t>> files = {
      {L"f0.txt", 10}, {L"f1.txt", 20}, {L"f2.txt", 30},
      {L"f3.txt", 40}, {L"f4.txt", 50},
  };
  std::unordered_map<std::wstring, int64_t> fileSizes(files.begin(), files.end());
  uintptr_t nextHandle = 0x1000;
  int openCount        = 0;
  int closeCount       = 0;

  VirtualDirectoryEnumerator en(
      [&](HANDLE dirHandle, PVOID buffer, ULONG bufferSize,
          FILE_INFORMATION_CLASS infoClass, BOOLEAN returnSingleEntry,
          PUNICODE_STRING fileName, BOOLEAN restartScan,
          ULONG_PTR& bytesReturned) -> NTSTATUS {
        bytesReturned = 0;
        if (infoClass != FileBothDirectoryInformation) {
          return STATUS_INFO_LENGTH_MISMATCH;
        }
        if (fileName == nullptr && !returnSingleEntry) {
          if (restartScan) {
            bulkDone[dirHandle] = false;
          }
          if (bulkDone[dirHandle]) {
            return STATUS_NO_MORE_FILES;
          }
          FileInformationBufferWriter bulk(buffer, bufferSize, infoClass);
          for (const auto& [name, sz] : files) {
            auto rec   = makeBothDirRecord(name);
            auto* info = reinterpret_cast<FILE_BOTH_DIR_INFORMATION*>(rec.data());
            info->EndOfFile.QuadPart = sz;
            EXPECT_EQ(STATUS_SUCCESS,
                      bulk.appendEntry(rec.data(), static_cast<ULONG>(rec.size())));
          }
          bulk.finalize();
          bytesReturned       = bulk.bytesWritten();
          bulkDone[dirHandle] = true;
          return STATUS_SUCCESS;
        }
        if (fileName == nullptr) {
          return STATUS_INFO_LENGTH_MISMATCH;
        }
        auto [it, inserted] = latchedPattern.emplace(
            dirHandle,
            std::wstring(fileName->Buffer, fileName->Length / sizeof(WCHAR)));
        const std::wstring& effective = it->second;
        auto szIt                     = fileSizes.find(effective);
        if (szIt == fileSizes.end()) {
          return STATUS_NO_SUCH_FILE;
        }
        auto rec   = makeBothDirRecord(effective);
        auto* info = reinterpret_cast<FILE_BOTH_DIR_INFORMATION*>(rec.data());
        info->EndOfFile.QuadPart = szIt->second;
        if (rec.size() > bufferSize) {
          return STATUS_BUFFER_OVERFLOW;
        }
        std::memcpy(buffer, rec.data(), rec.size());
        bytesReturned = rec.size();
        return STATUS_SUCCESS;
      },
      [&](const std::wstring&) {
        ++openCount;
        return reinterpret_cast<HANDLE>(nextHandle += 4);
      },
      [&](HANDLE h) {
        ++closeCount;
        latchedPattern.erase(h);
        bulkDone.erase(h);
      });

  std::vector<VirtualDirectoryEntry> entries;
  for (int i = 0; i < 5; ++i) {
    std::wstring name = L"f" + std::to_wstring(i) + L".txt";
    entries.push_back({LR"(C:\ntfsMod\)" + name, name});
  }
  en.setEntries(std::move(entries));

  std::vector<uint8_t> out(4096, 0);
  FileInformationBufferWriter writer(out.data(), static_cast<ULONG>(out.size()),
                                     FileBothDirectoryInformation);
  EXPECT_EQ(STATUS_SUCCESS, en.fillBuffer(writer, false));
  // 5 same-parent entries use 1 bulk open/close with FileName == nullptr, preserving
  // every file's distinct NTFS metadata without latching a single FileName template.
  EXPECT_EQ(1, openCount);
  EXPECT_EQ(1, closeCount);

  ULONG pos = 0;
  int seen  = 0;
  while (pos < writer.bytesWritten()) {
    const auto* info =
        reinterpret_cast<const FILE_BOTH_DIR_INFORMATION*>(out.data() + pos);
    const std::wstring name(info->FileName, info->FileNameLength / sizeof(WCHAR));
    ASSERT_TRUE(fileSizes.count(name) > 0);
    EXPECT_EQ(fileSizes[name], info->EndOfFile.QuadPart);
    ++seen;
    if (info->NextEntryOffset == 0) {
      break;
    }
    pos += info->NextEntryOffset;
  }
  EXPECT_EQ(5, seen);
}

TEST(VirtualDirectoryEnumeratorTest, PendingCountAndHasPendingIncludeBufferedRecords)
{
  FakeDirEnv env;
  const HANDLE hDir                   = reinterpret_cast<HANDLE>(0x400);
  env.dirHandles[LR"(C:\modPending)"] = hDir;

  std::vector<VirtualDirectoryEntry> entries;
  for (int i = 0; i < 18; ++i) {
    std::wstring name = L"p_" + std::to_wstring(i) + L".txt";
    env.dirContents[hDir].push_back(name);
    entries.push_back({LR"(C:\modPending\)" + name, name});
  }

  auto en = env.makeEnumerator();
  en.setEntries(std::move(entries));
  EXPECT_TRUE(en.hasPendingEntries());
  EXPECT_EQ(18u, en.pendingCount());

  std::vector<uint8_t> singleBuf(256, 0);
  FileInformationBufferWriter writer(singleBuf.data(),
                                     static_cast<ULONG>(singleBuf.size()),
                                     FileBothDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, en.fillBuffer(writer, true));

  // m_NextIndex has passed all 18 entries, yet 17 remain buffered in m_PendingSlices.
  EXPECT_TRUE(en.hasPendingEntries());
  EXPECT_EQ(17u, en.pendingCount());
}

TEST(VirtualDirectoryEnumeratorTest, PreSplitEntriesShadowingAndFlatSlabRestart)
{
  FakeDirEnv env;
  const HANDLE hDir                    = reinterpret_cast<HANDLE>(0x500);
  env.dirHandles[LR"(C:\modPreSplit)"] = hDir;

  std::vector<usvfs::PreSplitDirectoryEntry> entries;
  for (int i = 0; i < 10; ++i) {
    std::wstring realLeaf = L"ps_" + std::to_wstring(i) + L".esp";
    std::wstring virtName =
        (i % 2 == 0) ? (L"ps_alias_" + std::to_wstring(i) + L".esp") : realLeaf;
    env.dirContents[hDir].push_back(realLeaf);
    entries.push_back({LR"(C:\modPreSplit)", realLeaf, virtName});
  }

  auto en = env.makeEnumerator();
  en.setPreSplitEntries(std::move(entries), /*shadowVirtualNames=*/true);
  EXPECT_TRUE(en.hasShadowedFiles());
  EXPECT_EQ(10u, en.pendingCount());

  // Real buffer containing both shadowed (alias & direct) and unshadowed files.
  auto packed = packBulkRecords(
      {L"keep.esp", L"PS_ALIAS_0.ESP", L"PS_1.ESP", L"unshadowed_real.esp"});
  const ULONG compacted = en.filterAndCompactRealBuffer(
      packed.data(), static_cast<ULONG>(packed.size()), FileBothDirectoryInformation);
  const auto kept = readNamesFromBuffer(packed.data(), compacted);
  ASSERT_EQ(2u, kept.size());
  EXPECT_EQ(L"keep.esp", kept[0]);
  EXPECT_EQ(L"unshadowed_real.esp", kept[1]);

  // Drain first entry into tiny 256-byte buffer, verify slab holds remaining 9,
  // then drain all remaining entries in 256-byte chunks with 1 bulk query.
  std::vector<std::wstring> collected;
  for (;;) {
    std::vector<uint8_t> tiny(256, 0);
    FileInformationBufferWriter writer(tiny.data(), static_cast<ULONG>(tiny.size()),
                                       FileBothDirectoryInformation);
    const NTSTATUS st = en.fillBuffer(writer, false);
    if (st == STATUS_NO_MORE_FILES) {
      break;
    }
    ASSERT_EQ(STATUS_SUCCESS, st);
    auto chunk = readNamesFromBuffer(tiny.data(), writer.bytesWritten());
    ASSERT_FALSE(chunk.empty());
    collected.insert(collected.end(), chunk.begin(), chunk.end());
  }

  EXPECT_EQ(1, env.bulkQueries);
  EXPECT_EQ(10u, collected.size());
  EXPECT_EQ(0u, en.pendingCount());
  EXPECT_FALSE(en.hasPendingEntries());

  // restart() clears shadowed state and pending slab cleanly and allows re-scan.
  en.restart(true);
  EXPECT_FALSE(en.hasShadowedFiles());
  EXPECT_EQ(10u, en.pendingCount());
}
