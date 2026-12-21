#include <cstddef>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

#include <gtest/gtest.h>

#include <directory_enumerator.h>
#include <hooks/file_information_utils.h>

namespace
{

std::vector<uint8_t> makeDirEntry(std::wstring_view name, ULONG attributes = 0,
                                  ULONG fileIndex = 0)
{
  const size_t hdr = offsetof(FILE_DIRECTORY_INFORMATION, FileName);
  std::vector<uint8_t> buf(hdr + name.size() * sizeof(WCHAR), 0);
  auto* info           = reinterpret_cast<FILE_DIRECTORY_INFORMATION*>(buf.data());
  info->FileIndex      = fileIndex;
  info->FileAttributes = attributes;
  info->FileNameLength = static_cast<ULONG>(name.size() * sizeof(WCHAR));
  std::memcpy(info->FileName, name.data(), info->FileNameLength);
  return buf;
}

std::vector<uint8_t> makeBothDirEntry(std::wstring_view name,
                                      std::wstring_view shortName)
{
  const size_t hdr = offsetof(FILE_BOTH_DIR_INFORMATION, FileName);
  std::vector<uint8_t> buf(hdr + name.size() * sizeof(WCHAR), 0);
  auto* info            = reinterpret_cast<FILE_BOTH_DIR_INFORMATION*>(buf.data());
  info->FileNameLength  = static_cast<ULONG>(name.size() * sizeof(WCHAR));
  info->ShortNameLength = static_cast<CCHAR>(shortName.size() * sizeof(WCHAR));
  std::memcpy(info->ShortName, shortName.data(), info->ShortNameLength);
  std::memcpy(info->FileName, name.data(), info->FileNameLength);
  return buf;
}

std::vector<std::wstring> readAllNames(const void* buf, ULONG bytesWritten,
                                       FILE_INFORMATION_CLASS cls)
{
  std::vector<std::wstring> names;
  const uint8_t* base = static_cast<const uint8_t*>(buf);
  ULONG pos           = 0;
  while (pos < bytesWritten) {
    ULONG nextOffset = 0;
    std::wstring name;
    GetFileInformationData(cls, base + pos, nextOffset, name);
    names.push_back(std::move(name));
    if (nextOffset == 0) {
      break;
    }
    pos += nextOffset;
  }
  return names;
}

}  // namespace

TEST(FileInformationBufferWriterTest, BatchPackingAndAlignment)
{
  alignas(8) uint8_t out[512]{};
  usvfs::FileInformationBufferWriter writer(out, sizeof(out), FileDirectoryInformation);

  const auto e1 = makeDirEntry(L"a.txt");
  const auto e2 = makeDirEntry(L"longer_name.esp");
  const auto e3 = makeDirEntry(L"c");

  ASSERT_EQ(STATUS_SUCCESS,
            writer.appendEntry(e1.data(), static_cast<ULONG>(e1.size())));
  ASSERT_EQ(STATUS_SUCCESS,
            writer.appendEntry(e2.data(), static_cast<ULONG>(e2.size())));
  ASSERT_EQ(STATUS_SUCCESS,
            writer.appendEntry(e3.data(), static_cast<ULONG>(e3.size())));
  writer.finalize();

  EXPECT_EQ(writer.entryCount(), 3u);
  const auto names = readAllNames(out, writer.bytesWritten(), FileDirectoryInformation);
  ASSERT_EQ(names.size(), 3u);
  EXPECT_EQ(names[0], L"a.txt");
  EXPECT_EQ(names[1], L"longer_name.esp");
  EXPECT_EQ(names[2], L"c");

  // Verify every chained NextEntryOffset is 8-byte aligned and last is 0.
  const auto* p1 = reinterpret_cast<const FILE_DIRECTORY_INFORMATION*>(out);
  EXPECT_EQ(p1->NextEntryOffset % 8u, 0u);
  const auto* p2 =
      reinterpret_cast<const FILE_DIRECTORY_INFORMATION*>(out + p1->NextEntryOffset);
  EXPECT_EQ(p2->NextEntryOffset % 8u, 0u);
  const auto* p3 = reinterpret_cast<const FILE_DIRECTORY_INFORMATION*>(
      out + p1->NextEntryOffset + p2->NextEntryOffset);
  EXPECT_EQ(p3->NextEntryOffset, 0u);
}

TEST(FileInformationBufferWriterTest, OverflowAndInfoLengthMismatch)
{
  uint8_t tiny[16]{};
  usvfs::FileInformationBufferWriter tinyWriter(tiny, sizeof(tiny),
                                                FileDirectoryInformation);
  const auto e1 = makeDirEntry(L"abc.txt");
  EXPECT_EQ(STATUS_INFO_LENGTH_MISMATCH,
            tinyWriter.appendEntry(e1.data(), static_cast<ULONG>(e1.size())));

  const size_t hdr = offsetof(FILE_DIRECTORY_INFORMATION, FileName);
  std::vector<uint8_t> exactHeader(hdr, 0);
  usvfs::FileInformationBufferWriter hdrWriter(exactHeader.data(),
                                               static_cast<ULONG>(exactHeader.size()),
                                               FileDirectoryInformation);
  EXPECT_EQ(STATUS_BUFFER_OVERFLOW,
            hdrWriter.appendEntry(e1.data(), static_cast<ULONG>(e1.size())));
}

TEST(FileInformationBufferWriterTest, OverrideNameClearsShortNameAndChecksBounds)
{
  alignas(8) uint8_t out[256]{};
  usvfs::FileInformationBufferWriter writer(out, sizeof(out),
                                            FileBothDirectoryInformation);
  const auto e                   = makeBothDirEntry(L"old.txt", L"OLD~1.TXT");
  const std::wstring newLongName = L"a_much_longer_virtual_filename.plugin";
  ASSERT_EQ(STATUS_SUCCESS,
            writer.appendEntry(e.data(), static_cast<ULONG>(e.size()), newLongName));
  writer.finalize();

  const auto* info = reinterpret_cast<const FILE_BOTH_DIR_INFORMATION*>(out);
  EXPECT_EQ(info->ShortNameLength, 0);
  EXPECT_EQ(info->FileNameLength, newLongName.size() * sizeof(WCHAR));
  EXPECT_EQ(std::wstring(info->FileName, info->FileNameLength / sizeof(WCHAR)),
            newLongName);
}

TEST(VirtualDirectoryEnumeratorTest, ReusesParentHandleAndHandlesSingleEntry)
{
  std::unordered_map<std::wstring, std::vector<uint8_t>> fakeFiles;
  fakeFiles[L"a.esp"] = makeDirEntry(L"a.esp");
  fakeFiles[L"b.esp"] = makeDirEntry(L"b.esp");
  fakeFiles[L"c.esp"] = makeDirEntry(L"c.esp");

  int openCount  = 0;
  int closeCount = 0;

  usvfs::VirtualDirectoryEnumerator enumerator(
      [&](HANDLE, PVOID buffer, ULONG bufferSize, FILE_INFORMATION_CLASS infoClass,
          BOOLEAN returnSingleEntry, PUNICODE_STRING fileName, BOOLEAN restartScan,
          ULONG_PTR& bytesReturned) -> NTSTATUS {
        if (fileName && fileName->Buffer) {
          std::wstring key(fileName->Buffer, fileName->Length / sizeof(WCHAR));
          auto it = fakeFiles.find(key);
          if (it == fakeFiles.end() || it->second.size() > bufferSize) {
            return STATUS_NO_MORE_FILES;
          }
          std::memcpy(buffer, it->second.data(), it->second.size());
          bytesReturned = it->second.size();
          return STATUS_SUCCESS;
        }
        if (returnSingleEntry || !restartScan) {
          return STATUS_NO_MORE_FILES;
        }
        usvfs::FileInformationBufferWriter bulk(buffer, bufferSize, infoClass);
        for (const auto& kv : fakeFiles) {
          if (bulk.appendEntry(kv.second.data(),
                               static_cast<ULONG>(kv.second.size())) !=
              STATUS_SUCCESS) {
            break;
          }
        }
        bulk.finalize();
        bytesReturned = bulk.bytesWritten();
        return bytesReturned > 0 ? STATUS_SUCCESS : STATUS_NO_MORE_FILES;
      },
      [&](const std::wstring&) -> HANDLE {
        ++openCount;
        return reinterpret_cast<HANDLE>(static_cast<uintptr_t>(0x100 + openCount));
      },
      [&](HANDLE) {
        ++closeCount;
      });

  enumerator.setEntries({
      {LR"(C:\mods\m1\a.esp)", L"a.esp"},
      {LR"(C:\mods\m2\c.esp)", L"c.esp"},
      {LR"(C:\mods\m1\b.esp)", L"b.esp"},
  });

  // 2 entries in C:\mods\m1 (1 bulk open) + 1 entry in C:\mods\m2 (1 single open) = 2
  // opens!
  alignas(8) uint8_t out[1024]{};
  usvfs::FileInformationBufferWriter writer(out, sizeof(out), FileDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, enumerator.fillBuffer(writer, false));
  EXPECT_EQ(writer.entryCount(), 3u);
  EXPECT_EQ(openCount, 2);
  EXPECT_EQ(closeCount, 2);

  // ReturnSingleEntry emits exactly 1 entry per call.
  enumerator.restart();
  usvfs::FileInformationBufferWriter singleWriter(out, sizeof(out),
                                                  FileDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, enumerator.fillBuffer(singleWriter, true));
  EXPECT_EQ(singleWriter.entryCount(), 1u);

  enumerator.reset();
  EXPECT_EQ(closeCount, openCount);
}

TEST(VirtualDirectoryEnumeratorTest, ShadowingSuppressesRealWithoutSuppressingVirtual)
{
  auto eReal1 = makeDirEntry(L"keep.txt");
  auto eReal2 = makeDirEntry(L"shadowed.esp");
  const size_t pad =
      usvfs::FileInformationBufferWriter::alignUp8(eReal1.size()) - eReal1.size();
  std::vector<uint8_t> realBuf;
  realBuf.insert(realBuf.end(), eReal1.begin(), eReal1.end());
  realBuf.resize(realBuf.size() + pad, 0);
  reinterpret_cast<FILE_DIRECTORY_INFORMATION*>(realBuf.data())->NextEntryOffset =
      static_cast<ULONG>(realBuf.size());
  realBuf.insert(realBuf.end(), eReal2.begin(), eReal2.end());

  auto eVirt = makeDirEntry(L"real_target.esp");
  usvfs::VirtualDirectoryEnumerator enumerator(
      [&](HANDLE, PVOID buffer, ULONG bufferSize, FILE_INFORMATION_CLASS, BOOLEAN,
          PUNICODE_STRING, BOOLEAN, ULONG_PTR& bytesReturned) -> NTSTATUS {
        if (eVirt.size() > bufferSize) {
          return STATUS_BUFFER_OVERFLOW;
        }
        std::memcpy(buffer, eVirt.data(), eVirt.size());
        bytesReturned = eVirt.size();
        return STATUS_SUCCESS;
      },
      [](const std::wstring&) {
        return reinterpret_cast<HANDLE>(0x42);
      },
      [](HANDLE) {});

  enumerator.markShadowed(L"SHADOWED.ESP");
  enumerator.setEntries({{LR"(C:\mods\m1\real_target.esp)", L"shadowed.esp"}});

  const ULONG compacted = enumerator.filterAndCompactRealBuffer(
      realBuf.data(), static_cast<ULONG>(realBuf.size()), FileDirectoryInformation);
  const auto realNames =
      readAllNames(realBuf.data(), compacted, FileDirectoryInformation);
  ASSERT_EQ(realNames.size(), 1u);
  EXPECT_EQ(realNames[0], L"keep.txt");

  alignas(8) uint8_t vOut[256]{};
  usvfs::FileInformationBufferWriter writer(vOut, sizeof(vOut),
                                            FileDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, enumerator.fillBuffer(writer, false));
  const auto virtNames =
      readAllNames(vOut, writer.bytesWritten(), FileDirectoryInformation);
  ASSERT_EQ(virtNames.size(), 1u);
  EXPECT_EQ(virtNames[0], L"shadowed.esp");
}

TEST(VirtualDirectoryEnumeratorTest, TrailingBackslashDirectoryMappingsGroupCorrectly)
{
  int openCount = 0;

  usvfs::VirtualDirectoryEnumerator enumerator(
      [&](HANDLE, PVOID buffer, ULONG bufferSize, FILE_INFORMATION_CLASS infoClass,
          BOOLEAN, PUNICODE_STRING fileName, BOOLEAN restartScan,
          ULONG_PTR& bytesReturned) -> NTSTATUS {
        if (fileName && fileName->Buffer) {
          std::wstring leaf(fileName->Buffer, fileName->Length / sizeof(WCHAR));
          auto e = makeDirEntry(leaf);
          if (e.size() > bufferSize) {
            return STATUS_BUFFER_OVERFLOW;
          }
          std::memcpy(buffer, e.data(), e.size());
          bytesReturned = e.size();
          return STATUS_SUCCESS;
        }
        if (!restartScan) {
          return STATUS_NO_MORE_FILES;
        }
        usvfs::FileInformationBufferWriter bulk(buffer, bufferSize, infoClass);
        for (const auto& leaf : {std::wstring(L"meshes"), std::wstring(L"textures")}) {
          auto e = makeDirEntry(leaf);
          bulk.appendEntry(e.data(), static_cast<ULONG>(e.size()));
        }
        bulk.finalize();
        bytesReturned = bulk.bytesWritten();
        return STATUS_SUCCESS;
      },
      [&](const std::wstring&) -> HANDLE {
        ++openCount;
        return reinterpret_cast<HANDLE>(static_cast<uintptr_t>(0x200 + openCount));
      },
      [](HANDLE) {});

  enumerator.setEntries({
      {LR"(C:\Mods\ModA\meshes\)", L"meshes"},
      {LR"(C:\Mods\ModA\textures\.)", L"textures"},
  });

  alignas(8) uint8_t out[512]{};
  usvfs::FileInformationBufferWriter writer(out, sizeof(out), FileDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, enumerator.fillBuffer(writer, false));
  EXPECT_EQ(writer.entryCount(), 2u);
  EXPECT_EQ(openCount, 1);  // Both share parent C:\Mods\ModA (single bulk scan)
  const auto names = readAllNames(out, writer.bytesWritten(), FileDirectoryInformation);
  ASSERT_EQ(names.size(), 2u);
  EXPECT_EQ(names[0], L"meshes");
  EXPECT_EQ(names[1], L"textures");
}

TEST(VirtualDirectoryEnumeratorTest, RestartPreservesEntriesAndResetsCursor)
{
  auto e = makeDirEntry(L"item.esp");
  usvfs::VirtualDirectoryEnumerator enumerator(
      [&](HANDLE, PVOID buffer, ULONG bufferSize, FILE_INFORMATION_CLASS, BOOLEAN,
          PUNICODE_STRING, BOOLEAN, ULONG_PTR& bytesReturned) -> NTSTATUS {
        if (e.size() > bufferSize) {
          return STATUS_BUFFER_OVERFLOW;
        }
        std::memcpy(buffer, e.data(), e.size());
        bytesReturned = e.size();
        return STATUS_SUCCESS;
      },
      [](const std::wstring&) {
        return reinterpret_cast<HANDLE>(0x55);
      },
      [](HANDLE) {});

  enumerator.setEntries({{LR"(C:\Mods\M1\item.esp)", L"item.esp"}});

  alignas(8) uint8_t out[256]{};
  usvfs::FileInformationBufferWriter w1(out, sizeof(out), FileDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, enumerator.fillBuffer(w1, false));
  EXPECT_EQ(w1.entryCount(), 1u);

  usvfs::FileInformationBufferWriter w2(out, sizeof(out), FileDirectoryInformation);
  EXPECT_EQ(STATUS_NO_MORE_FILES, enumerator.fillBuffer(w2, false));

  enumerator.restart(true);
  usvfs::FileInformationBufferWriter w3(out, sizeof(out), FileDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, enumerator.fillBuffer(w3, false));
  EXPECT_EQ(w3.entryCount(), 1u);
}

TEST(VirtualDirectoryEnumeratorTest, SortedEntriesReuseSingleHandleAndCloseOnFinish)
{
  int openCount  = 0;
  int closeCount = 0;

  usvfs::VirtualDirectoryEnumerator enumerator(
      [&](HANDLE, PVOID buffer, ULONG bufferSize, FILE_INFORMATION_CLASS infoClass,
          BOOLEAN, PUNICODE_STRING fileName, BOOLEAN restartScan,
          ULONG_PTR& bytesReturned) -> NTSTATUS {
        if (fileName && fileName->Buffer) {
          std::wstring leaf(fileName->Buffer, fileName->Length / sizeof(WCHAR));
          auto e = makeDirEntry(leaf);
          if (e.size() > bufferSize) {
            return STATUS_BUFFER_OVERFLOW;
          }
          std::memcpy(buffer, e.data(), e.size());
          bytesReturned = e.size();
          return STATUS_SUCCESS;
        }
        if (!restartScan) {
          return STATUS_NO_MORE_FILES;
        }
        usvfs::FileInformationBufferWriter bulk(buffer, bufferSize, infoClass);
        for (const wchar_t* leaf :
             {L"f1.esp", L"f2.esp", L"f3.esp", L"f4.esp", L"f5.esp", L"f6.esp"}) {
          auto e = makeDirEntry(leaf);
          bulk.appendEntry(e.data(), static_cast<ULONG>(e.size()));
        }
        bulk.finalize();
        bytesReturned = bulk.bytesWritten();
        return STATUS_SUCCESS;
      },
      [&](const std::wstring&) -> HANDLE {
        ++openCount;
        return reinterpret_cast<HANDLE>(static_cast<uintptr_t>(0x300 + openCount));
      },
      [&](HANDLE) {
        ++closeCount;
      });

  // Interleaved entries from 2 parent dirs sort contiguously => 1 bulk open/close each.
  enumerator.setEntries({
      {LR"(C:\Mods\ModA\f1.esp)", L"f1.esp"},
      {LR"(C:\Mods\ModB\f2.esp)", L"f2.esp"},
      {LR"(C:\Mods\ModA\f3.esp)", L"f3.esp"},
      {LR"(C:\Mods\ModB\f4.esp)", L"f4.esp"},
      {LR"(C:\Mods\ModA\f5.esp)", L"f5.esp"},
      {LR"(C:\Mods\ModB\f6.esp)", L"f6.esp"},
  });
  // Bulk runs (>= 2) open once and immediately close on run completion so no
  // mod directories stay pinned open.
  alignas(8) uint8_t out[1024]{};
  usvfs::FileInformationBufferWriter wAlt(out, sizeof(out), FileDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, enumerator.fillBuffer(wAlt, false));
  EXPECT_EQ(wAlt.entryCount(), 6u);
  EXPECT_EQ(openCount, 2);
  EXPECT_EQ(closeCount, 2);
}

TEST(VirtualDirectoryEnumeratorTest, PreSplitEntriesShadowingDedupAndAliases)
{
  int openCount  = 0;
  int closeCount = 0;

  usvfs::VirtualDirectoryEnumerator enumerator(
      [&](HANDLE, PVOID buffer, ULONG bufferSize, FILE_INFORMATION_CLASS infoClass,
          BOOLEAN, PUNICODE_STRING fileName, BOOLEAN restartScan,
          ULONG_PTR& bytesReturned) -> NTSTATUS {
        if (fileName && fileName->Buffer) {
          std::wstring leaf(fileName->Buffer, fileName->Length / sizeof(WCHAR));
          auto e = makeDirEntry(leaf);
          if (e.size() > bufferSize) {
            return STATUS_BUFFER_OVERFLOW;
          }
          std::memcpy(buffer, e.data(), e.size());
          bytesReturned = e.size();
          return STATUS_SUCCESS;
        }
        if (!restartScan) {
          return STATUS_NO_MORE_FILES;
        }
        usvfs::FileInformationBufferWriter bulk(buffer, bufferSize, infoClass);
        for (const wchar_t* leaf : {L"same.txt", L"real_alias.esp", L"case.ini"}) {
          auto e = makeDirEntry(leaf);
          bulk.appendEntry(e.data(), static_cast<ULONG>(e.size()));
        }
        bulk.finalize();
        bytesReturned = bulk.bytesWritten();
        return STATUS_SUCCESS;
      },
      [&](const std::wstring&) -> HANDLE {
        ++openCount;
        return reinterpret_cast<HANDLE>(static_cast<uintptr_t>(0x400 + openCount));
      },
      [&](HANDLE) {
        ++closeCount;
      });

  enumerator.setPreSplitEntries(
      {
          {LR"(C:\Mods\ModA)", L"same.txt", L"same.txt"},
          {LR"(c:\mods\moda\)", L"real_alias.esp", L"virtual_alias.esp"},
          {LR"(C:\Mods\ModA)", L"case.ini", L"CASE.INI"},
      },
      /*shadowVirtualNames=*/true);

  EXPECT_TRUE(enumerator.hasShadowedFiles());

  // Verify shadowing drops real entries matching effective virtual names.
  auto realKeep    = makeDirEntry(L"unshadowed.txt");
  auto realShadow1 = makeDirEntry(L"SAME.TXT");
  auto realShadow2 = makeDirEntry(L"VIRTUAL_ALIAS.ESP");
  std::vector<uint8_t> realBuf(512, 0);
  usvfs::FileInformationBufferWriter realWriter(
      realBuf.data(), static_cast<ULONG>(realBuf.size()), FileDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, realWriter.appendEntry(
                                realKeep.data(), static_cast<ULONG>(realKeep.size())));
  ASSERT_EQ(STATUS_SUCCESS,
            realWriter.appendEntry(realShadow1.data(),
                                   static_cast<ULONG>(realShadow1.size())));
  ASSERT_EQ(STATUS_SUCCESS,
            realWriter.appendEntry(realShadow2.data(),
                                   static_cast<ULONG>(realShadow2.size())));
  realWriter.finalize();

  const ULONG compacted = enumerator.filterAndCompactRealBuffer(
      realBuf.data(), realWriter.bytesWritten(), FileDirectoryInformation);
  const auto kept = readAllNames(realBuf.data(), compacted, FileDirectoryInformation);
  ASSERT_EQ(kept.size(), 1u);
  EXPECT_EQ(kept[0], L"unshadowed.txt");

  // All 3 share one deduplicated ParentGroup (case-insensitive + trailing slash).
  alignas(8) uint8_t out[1024]{};
  usvfs::FileInformationBufferWriter writer(out, sizeof(out), FileDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, enumerator.fillBuffer(writer, false));
  EXPECT_EQ(openCount, 1);
  EXPECT_EQ(closeCount, 1);

  const auto names = readAllNames(out, writer.bytesWritten(), FileDirectoryInformation);
  ASSERT_EQ(names.size(), 3u);
  EXPECT_EQ(names[0], L"same.txt");
  EXPECT_EQ(names[1], L"virtual_alias.esp");
  EXPECT_EQ(names[2], L"CASE.INI");
}

TEST(VirtualDirectoryEnumeratorTest, FlatSlabDrainsTinyBuffersAndRestartClears)
{
  int bulkQueries = 0;
  usvfs::VirtualDirectoryEnumerator enumerator(
      [&](HANDLE, PVOID buffer, ULONG bufferSize, FILE_INFORMATION_CLASS infoClass,
          BOOLEAN, PUNICODE_STRING fileName, BOOLEAN restartScan,
          ULONG_PTR& bytesReturned) -> NTSTATUS {
        if (fileName != nullptr || !restartScan) {
          return STATUS_NO_MORE_FILES;
        }
        ++bulkQueries;
        usvfs::FileInformationBufferWriter bulk(buffer, bufferSize, infoClass);
        for (int i = 0; i < 12; ++i) {
          std::wstring leaf = L"slab_file_" + std::to_wstring(i) + L".dat";
          auto e            = makeDirEntry(leaf);
          EXPECT_EQ(STATUS_SUCCESS,
                    bulk.appendEntry(e.data(), static_cast<ULONG>(e.size())));
        }
        bulk.finalize();
        bytesReturned = bulk.bytesWritten();
        return STATUS_SUCCESS;
      },
      [](const std::wstring&) {
        return reinterpret_cast<HANDLE>(0x777);
      },
      [](HANDLE) {});

  std::vector<usvfs::PreSplitDirectoryEntry> entries;
  for (int i = 0; i < 12; ++i) {
    std::wstring leaf = L"slab_file_" + std::to_wstring(i) + L".dat";
    std::wstring virt =
        (i % 3 == 0) ? (L"alias_" + std::to_wstring(i) + L".dat") : leaf;
    entries.push_back({LR"(C:\Mods\SlabMod)", leaf, virt});
  }
  enumerator.setPreSplitEntries(std::move(entries), /*shadowVirtualNames=*/true);

  std::vector<std::wstring> collected;
  for (;;) {
    alignas(8) uint8_t tiny[256]{};
    usvfs::FileInformationBufferWriter w(tiny, sizeof(tiny), FileDirectoryInformation);
    const NTSTATUS st = enumerator.fillBuffer(w, false);
    if (st == STATUS_NO_MORE_FILES) {
      break;
    }
    ASSERT_EQ(STATUS_SUCCESS, st);
    auto chunk = readAllNames(tiny, w.bytesWritten(), FileDirectoryInformation);
    ASSERT_FALSE(chunk.empty());
    collected.insert(collected.end(), chunk.begin(), chunk.end());
    if (collected.size() >= 4 && collected.size() < 12) {
      // Mid-drain restart clears pending slab and resets cursor cleanly.
      EXPECT_EQ(enumerator.pendingCount(), 12u - collected.size());
      enumerator.restart(true);
      EXPECT_FALSE(enumerator.hasShadowedFiles());
      EXPECT_EQ(enumerator.pendingCount(), 12u);
      break;
    }
  }
  EXPECT_EQ(bulkQueries, 1);

  // Full drain after restart succeeds with a single new bulk scan.
  collected.clear();
  for (;;) {
    alignas(8) uint8_t tiny[256]{};
    usvfs::FileInformationBufferWriter w(tiny, sizeof(tiny), FileDirectoryInformation);
    const NTSTATUS st = enumerator.fillBuffer(w, false);
    if (st == STATUS_NO_MORE_FILES) {
      break;
    }
    ASSERT_EQ(STATUS_SUCCESS, st);
    auto chunk = readAllNames(tiny, w.bytesWritten(), FileDirectoryInformation);
    collected.insert(collected.end(), chunk.begin(), chunk.end());
  }
  EXPECT_EQ(bulkQueries, 2);
  EXPECT_EQ(collected.size(), 12u);
  EXPECT_EQ(enumerator.pendingCount(), 0u);
  EXPECT_FALSE(enumerator.hasPendingEntries());
}

TEST(VirtualDirectoryEnumeratorTest, SkipFiltersAndNonAsciiCaseFolding)
{
  usvfs::VirtualDirectoryEnumerator enumerator;
  enumerator.setSkipFilters({L".mohidden"}, {L".git"});
  EXPECT_TRUE(enumerator.hasSkipFilters());

  // Non-ASCII shadowing matches regardless of case.
  enumerator.markShadowed(L"\u00DCbung.esp");
  enumerator.markShadowed(L"\u00C9p\u00E9e.nif");
  enumerator.markShadowed(L"\u041F\u0440\u0438\u0432\u0435\u0442.ltx");

  std::vector<uint8_t> buf(2048, 0);
  usvfs::FileInformationBufferWriter writer(buf.data(), static_cast<ULONG>(buf.size()),
                                            FileDirectoryInformation);
  struct EntrySpec
  {
    const wchar_t* name;
    ULONG attrs;
  };
  for (const EntrySpec& spec : {
           EntrySpec{L"keep.esp", FILE_ATTRIBUTE_NORMAL},
           EntrySpec{L"hidden.MOHIDDEN", FILE_ATTRIBUTE_NORMAL},
           EntrySpec{L".GIT", FILE_ATTRIBUTE_DIRECTORY},
           EntrySpec{L".git", FILE_ATTRIBUTE_NORMAL},  // file named .git kept
           EntrySpec{L"dir.mohidden",
                     FILE_ATTRIBUTE_DIRECTORY},  // dir ending in .mohidden kept
           EntrySpec{L"\u00FCbung.esp", FILE_ATTRIBUTE_NORMAL},
           EntrySpec{L"\u00E9p\u00E9e.nif", FILE_ATTRIBUTE_NORMAL},
           EntrySpec{L"\u043F\u0440\u0438\u0432\u0435\u0442.ltx",
                     FILE_ATTRIBUTE_NORMAL},
           EntrySpec{L"also_keep.nif", FILE_ATTRIBUTE_NORMAL},
       }) {
    auto entry = makeDirEntry(spec.name, spec.attrs);
    ASSERT_EQ(STATUS_SUCCESS,
              writer.appendEntry(entry.data(), static_cast<ULONG>(entry.size())));
  }
  writer.finalize();

  const ULONG compacted = enumerator.filterAndCompactRealBuffer(
      buf.data(), writer.bytesWritten(), FileDirectoryInformation);
  const auto kept = readAllNames(buf.data(), compacted, FileDirectoryInformation);
  ASSERT_EQ(kept.size(), 4u);
  EXPECT_EQ(kept[0], L"keep.esp");
  EXPECT_EQ(kept[1], L".git");
  EXPECT_EQ(kept[2], L"dir.mohidden");
  EXPECT_EQ(kept[3], L"also_keep.nif");

  // restart(false) retains skip filters; reset() clears them.
  enumerator.restart(false);
  EXPECT_TRUE(enumerator.hasSkipFilters());
  enumerator.reset();
  EXPECT_FALSE(enumerator.hasSkipFilters());
}

TEST(VirtualDirectoryEnumeratorTest, SelectivePatternAvoidsBulkScanOnSmallMatches)
{
  int patternQueries = 0;
  int bulkQueries    = 0;

  usvfs::VirtualDirectoryEnumerator enumerator(
      [&](HANDLE, PVOID buffer, ULONG bufferSize, FILE_INFORMATION_CLASS, BOOLEAN,
          PUNICODE_STRING fileName, BOOLEAN, ULONG_PTR& bytesReturned) -> NTSTATUS {
        if (fileName && fileName->Buffer) {
          ++patternQueries;
          std::wstring leaf(fileName->Buffer, fileName->Length / sizeof(WCHAR));
          auto e = makeDirEntry(leaf);
          if (e.size() > bufferSize) {
            return STATUS_BUFFER_OVERFLOW;
          }
          std::memcpy(buffer, e.data(), e.size());
          bytesReturned = e.size();
          return STATUS_SUCCESS;
        }
        ++bulkQueries;
        return STATUS_NO_MORE_FILES;
      },
      [](const std::wstring&) {
        return reinterpret_cast<HANDLE>(0x888);
      },
      [](HANDLE) {});

  enumerator.setPreSplitEntries(
      {
          {LR"(C:\Mods\HugeTextures)", L"z_armor_01.dds", L"z_armor_01.dds"},
          {LR"(C:\Mods\HugeTextures)", L"z_armor_02.dds", L"z_armor_02.dds"},
          {LR"(C:\Mods\HugeTextures)", L"z_armor_03.dds", L"z_armor_03.dds"},
      },
      /*shadowVirtualNames=*/true, /*selectivePattern=*/true);

  alignas(8) uint8_t out[1024]{};
  usvfs::FileInformationBufferWriter writer(out, sizeof(out), FileDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, enumerator.fillBuffer(writer, false));
  EXPECT_EQ(writer.entryCount(), 3u);
  EXPECT_EQ(patternQueries, 3);
  EXPECT_EQ(bulkQueries, 0);
}

TEST(VirtualDirectoryEnumeratorTest, MovePreservesPendingSlabAndParentGroups)
{
  usvfs::VirtualDirectoryEnumerator src(
      [&](HANDLE, PVOID buffer, ULONG bufferSize, FILE_INFORMATION_CLASS infoClass,
          BOOLEAN, PUNICODE_STRING fileName, BOOLEAN restartScan,
          ULONG_PTR& bytesReturned) -> NTSTATUS {
        if (fileName != nullptr || !restartScan) {
          return STATUS_NO_MORE_FILES;
        }
        usvfs::FileInformationBufferWriter bulk(buffer, bufferSize, infoClass);
        for (int i = 0; i < 8; ++i) {
          auto e = makeDirEntry(L"mv_" + std::to_wstring(i) + L".dat");
          EXPECT_EQ(STATUS_SUCCESS,
                    bulk.appendEntry(e.data(), static_cast<ULONG>(e.size())));
        }
        bulk.finalize();
        bytesReturned = bulk.bytesWritten();
        return STATUS_SUCCESS;
      },
      [](const std::wstring&) {
        return reinterpret_cast<HANDLE>(0x999);
      },
      [](HANDLE) {});

  std::vector<usvfs::PreSplitDirectoryEntry> entries;
  for (int i = 0; i < 8; ++i) {
    std::wstring name = L"mv_" + std::to_wstring(i) + L".dat";
    entries.push_back({LR"(C:\Mods\MoveMod)", name, name});
  }
  src.setPreSplitEntries(std::move(entries), /*shadowVirtualNames=*/true);

  alignas(8) uint8_t tiny[256]{};
  usvfs::FileInformationBufferWriter w1(tiny, sizeof(tiny), FileDirectoryInformation);
  ASSERT_EQ(STATUS_SUCCESS, src.fillBuffer(w1, false));
  const size_t firstCount = w1.entryCount();
  ASSERT_GT(firstCount, 0u);
  ASSERT_LT(firstCount, 8u);
  ASSERT_GT(src.pendingCount(), 0u);

  usvfs::VirtualDirectoryEnumerator dst(std::move(src));
  EXPECT_EQ(dst.pendingCount(), 8u - firstCount);

  size_t total = firstCount;
  for (;;) {
    usvfs::FileInformationBufferWriter wn(tiny, sizeof(tiny), FileDirectoryInformation);
    const NTSTATUS st = dst.fillBuffer(wn, false);
    if (st == STATUS_NO_MORE_FILES) {
      break;
    }
    ASSERT_EQ(STATUS_SUCCESS, st);
    total += wn.entryCount();
  }
  EXPECT_EQ(total, 8u);
  EXPECT_EQ(dst.pendingCount(), 0u);
}
