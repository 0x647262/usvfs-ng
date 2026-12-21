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
#include "virtual_linker.h"

#include <array>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/filesystem.hpp>
#include <spdlog/spdlog.h>

#include <formatters.h>
#include <stringcast.h>
#include <stringutils.h>
#include <usvfs.h>
#include <vfs_path_policy.h>
#include <winapi.h>

namespace bfs = boost::filesystem;
namespace bip = boost::interprocess;
namespace ush = usvfs::shared;

namespace usvfs
{

namespace
{

  template <std::size_t LongestExtension, std::size_t ExtensionsCount>
  bool
  extensionMatchesCI(std::string_view name,
                     const std::array<std::string_view, ExtensionsCount>& extensionsLC,
                     const std::array<std::string_view, ExtensionsCount>& extensionsUC)
  {
    constexpr std::size_t longestExtensionWithDot = LongestExtension + 1;

    if (name.size() < longestExtensionWithDot) {
      return false;
    }

    for (std::size_t i = 0; i < ExtensionsCount; ++i) {
      const std::size_t extensionLength        = extensionsLC[i].size();
      const std::size_t extensionLengthWithDot = extensionLength + 1;

      if (name.size() < extensionLengthWithDot) {
        continue;
      }

      if (name[name.size() - extensionLengthWithDot] != '.') {
        continue;
      }

      const auto* p = name.data() + name.size() - extensionLength;
      bool found    = true;
      for (std::size_t c = 0; c < extensionLength; ++c) {
        if (*p != extensionsLC[i][c] && *p != extensionsUC[i][c]) {
          found = false;
          break;
        }
        ++p;
      }

      if (found) {
        return true;
      }
    }

    return false;
  }

  inline char asciiLowerChar(char ch) noexcept
  {
    return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + ('a' - 'A')) : ch;
  }

  inline bool asciiIEquals(std::string_view a, std::string_view b) noexcept
  {
    if (a.size() != b.size()) {
      return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
      if (asciiLowerChar(a[i]) != asciiLowerChar(b[i])) {
        return false;
      }
    }
    return true;
  }

  inline bool asciiIEndsWith(std::string_view str, std::string_view suffix) noexcept
  {
    if (suffix.size() > str.size()) {
      return false;
    }
    return asciiIEquals(str.substr(str.size() - suffix.size()), suffix);
  }

  bool fileNameInSkipSuffixes(std::string_view fileNameUtf8,
                              const std::vector<std::string>& skipFileSuffixes)
  {
    for (const auto& skipFileSuffix : skipFileSuffixes) {
      if (asciiIEndsWith(fileNameUtf8, skipFileSuffix)) {
        spdlog::get("usvfs")->debug(
            "file '{}' should be skipped, matches file suffix '{}'", fileNameUtf8,
            skipFileSuffix);
        return true;
      }
    }
    return false;
  }

  bool fileNameInSkipDirectories(std::string_view directoryNameUtf8,
                                 const std::vector<std::string>& skipDirectories)
  {
    for (const auto& skipDir : skipDirectories) {
      if (asciiIEquals(directoryNameUtf8, skipDir)) {
        spdlog::get("usvfs")->debug("directory '{}' should be skipped",
                                    directoryNameUtf8);
        return true;
      }
    }
    return false;
  }

  ush::TreeFlags convertRedirectionFlags(unsigned int flags)
  {
    ush::TreeFlags result = 0;
    if (flags & LINKFLAG_CREATETARGET) {
      result |= ush::FLAG_CREATETARGET;
    }
    return result;
  }

  struct SubdirTask
  {
    std::wstring sourceW;
    std::wstring destinationW;
    std::string sourceU8WithSlash;
    std::string destU8WithSlash;
  };

  struct PendingChildInsert
  {
    std::string leafName;
    bool useDirPrefix{true};
    std::string explicitTarget;
    ush::TreeFlags itemFlags{0};
    bool itemOverwrite{true};
  };

  bool linkDirectoryRecursive(HookContext& context, const std::wstring& sourceW,
                              const std::wstring& destinationW,
                              const std::string& sourceU8WithSlash,
                              const std::string& destU8WithSlash, unsigned int flags,
                              const std::vector<std::string>& skipDirectories,
                              const std::vector<std::string>& skipFileSuffixes,
                              std::vector<uint8_t>& scratchBuf,
                              std::vector<winapi::ex::wide::FileResult>& dirResults)
  {
    auto& redirTable     = context.redirectionTable();
    const auto dirFlags  = static_cast<ush::TreeFlags>(ush::FLAG_DIRECTORY |
                                                       convertRedirectionFlags(flags));
    const bool overwrite = (flags & LINKFLAG_CREATETARGET) != 0;
    const std::string_view destView(
        destU8WithSlash.data(),
        destU8WithSlash.empty() ? 0 : destU8WithSlash.size() - 1);

    std::wstring queryPath = sourceW;
    if (queryPath.length() >= MAX_PATH &&
        !ush::startswith(queryPath.c_str(), LR"(\\?\)")) {
      queryPath = LR"(\\?\)" + queryPath;
    }

    // Perform directory I/O BEFORE taking any SharedWriteLock so writers never
    // block other processes on filesystem latency.
    dirResults.clear();
    winapi::ex::wide::quickFindFiles(queryPath.c_str(), L"*", scratchBuf, dirResults);

    std::vector<SubdirTask> subdirs;
    std::vector<PendingChildInsert> pendingInserts;
    std::vector<std::string> inverseLeaves;
    bool hasPrefixUser = false;
    core::Utf8PathBuffer utf8Buf;

    for (const winapi::ex::wide::FileResult& file : dirResults) {
      if (file.attributes & FILE_ATTRIBUTE_DIRECTORY) {
        if (file.fileName == L"." || file.fileName == L"..") {
          continue;
        }

        const std::string_view nameView = utf8Buf.assign(file.fileName);
        if (fileNameInSkipDirectories(nameView, skipDirectories)) {
          if (flags & LINKFLAG_FAILIFSKIPPED) {
            spdlog::get("usvfs")->debug(
                "directory '{}' skipped, failing as defined by link flags", nameView);
            return false;
          }
          continue;
        }

        const std::wstring childSourceW = sourceW + L"\\" + file.fileName;
        const std::wstring childDestW   = destinationW + L"\\" + file.fileName;

        if ((flags & LINKFLAG_FAILIFEXISTS) &&
            winapi::ex::wide::fileExists(childDestW.c_str())) {
          continue;
        }

        std::string nameU8(nameView);
        std::string childSourceU8 = sourceU8WithSlash + nameU8 + "\\";
        std::string childDestU8   = destU8WithSlash + nameU8 + "\\";

        PendingChildInsert ins;
        ins.leafName       = nameU8;
        ins.useDirPrefix   = false;
        ins.explicitTarget = childSourceU8;
        ins.itemFlags      = dirFlags;
        ins.itemOverwrite  = overwrite;
        pendingInserts.push_back(std::move(ins));

        subdirs.push_back({childSourceW, childDestW, std::move(childSourceU8),
                           std::move(childDestU8)});
      } else {
        const std::string_view nameView = utf8Buf.assign(file.fileName);
        if (fileNameInSkipSuffixes(nameView, skipFileSuffixes)) {
          if (flags & LINKFLAG_FAILIFSKIPPED) {
            spdlog::get("usvfs")->debug(
                "file '{}' skipped, failing as defined by link flags", nameView);
            return false;
          }
          continue;
        }

        std::string nameU8(nameView);
        if (VirtualLinker::shouldAddToInverseTree(nameU8)) {
          inverseLeaves.push_back(nameU8);
        }

        PendingChildInsert ins;
        ins.leafName      = std::move(nameU8);
        ins.useDirPrefix  = true;
        ins.itemFlags     = 0;
        ins.itemOverwrite = true;
        hasPrefixUser     = true;
        pendingInserts.push_back(std::move(ins));
      }
    }

    // Release dirResults contents before recursing (capacity stays allocated).
    dirResults.clear();

    // Intern the directory prefix and insert all child entries under ONE
    // SharedWriteLock acquisition per directory (cuts kernel mutex ops in half).
    // Never holds a NodePtrT across writeLock() or grow(), eliminating any
    // possibility of use-after-unmap if another process grows SHM concurrently.
    if (!pendingInserts.empty()) {
      size_t insertIdx = 0;

      while (insertIdx < pendingInserts.size()) {
        bool needGrow      = false;
        bool needCreateDir = false;

        {
          auto writeLock           = redirTable.writeLock();
          const uint64_t lockedGen = redirTable.generation();
          RedirectionTree* dirRaw  = const_cast<RedirectionTree*>(
              std::as_const(redirTable)->findNodeRaw(destView));
          if (dirRaw == nullptr) {
            needCreateDir = true;
          } else {
            try {
              const uint32_t dirPrefixId =
                  hasPrefixUser
                      ? redirTable.internPrefixLocked(writeLock, sourceU8WithSlash)
                      : RedirectionTreeContainer::kNoPrefix;
              for (; insertIdx < pendingInserts.size(); ++insertIdx) {
                const PendingChildInsert& ins = pendingInserts[insertIdx];
                const RedirectionDataLocal data =
                    ins.useDirPrefix ? RedirectionDataLocal::fromPrefix(dirPrefixId)
                                     : RedirectionDataLocal(ins.explicitTarget);
                redirTable.tryAddChildLocked(writeLock, dirRaw, lockedGen, ins.leafName,
                                             data, ins.itemFlags, ins.itemOverwrite);
              }
            } catch (const bip::bad_alloc&) {
              needGrow = true;
            }
          }
        }

        if (needCreateDir) {
          RedirectionTree::NodePtrT created = redirTable.addDirectory(
              destU8WithSlash, RedirectionDataLocal(sourceU8WithSlash), dirFlags,
              overwrite);
          const bool ok = (created.get() != nullptr);
          created.reset();
          if (!ok) {
            redirTable.ensureUpToDate();
            bool existsNow = false;
            redirTable.withReadLock([&]() {
              existsNow = (std::as_const(redirTable)->findNodeRaw(destView) != nullptr);
            });
            if (!existsNow) {
              return false;
            }
          }
        } else if (needGrow) {
          redirTable.grow();
        }
      }
    }

    // Insert inverse-tree entries outside redirTable's SharedWriteLock.
    for (const std::string& leafU8 : inverseLeaves) {
      context.inverseTable().addFile(bfs::path(sourceW) / leafU8,
                                     RedirectionDataLocal(destU8WithSlash + leafU8), 0,
                                     true);
    }

    for (const SubdirTask& sub : subdirs) {
      if (!linkDirectoryRecursive(context, sub.sourceW, sub.destinationW,
                                  sub.sourceU8WithSlash, sub.destU8WithSlash, flags,
                                  skipDirectories, skipFileSuffixes, scratchBuf,
                                  dirResults)) {
        return false;
      }
    }

    return true;
  }

}  // namespace

bool VirtualLinker::shouldAddToInverseTree(std::string_view name)
{
  static constexpr std::array<std::string_view, 2> extensionsLC{"exe", "dll"};
  static constexpr std::array<std::string_view, 2> extensionsUC{"EXE", "DLL"};
  constexpr std::size_t longestExtension = 3;

  return extensionMatchesCI<longestExtension>(name, extensionsLC, extensionsUC);
}

bool VirtualLinker::assertPathExists(RedirectionTreeContainer& table, LPCWSTR path)
{
  bfs::path p(path);
  p = p.parent_path();

  RedirectionTree::NodeT* current = table.get();

  for (auto iter = p.begin(); iter != p.end(); iter = ush::nextIter(iter, p.end())) {
    const std::string component = iter->string();
    bool exists                 = false;
    RedirectionTree::NodePtrT found;
    bfs::path targetPath;
    fs::path currentPath;

    table.withReadLock([&]() {
      exists = current->exists(component);
      if (exists) {
        found = current->node(component);
      } else {
        std::string targetScratch;
        const std::string_view resolved =
            resolveTargetUtf8(table, *current, targetScratch);
        targetPath =
            !resolved.empty() ? bfs::path(std::string(resolved)) / *iter : *iter / "\\";
        currentPath = current->path();
      }
    });

    if (exists) {
      current = found.get().get();
    } else {
      if (is_directory(targetPath) || is_symlink(targetPath) ||
          status(targetPath).type() == bfs::file_type::reparse_file) {
        RedirectionTree::NodePtrT newNode = table.addDirectory(
            currentPath / *iter, targetPath.string().c_str(), ush::FLAG_DUMMY, false);
        if (!newNode) {
          const fs::path nodePath = currentPath / *iter;
          table.ensureUpToDate();
          table.withReadLock([&]() {
            newNode = std::as_const(table)->findNode(nodePath);
          });
        }
        if (!newNode) {
          return false;
        }
        current = newNode.get().get();
      } else {
        spdlog::get("usvfs")->info("{} doesn't exist", targetPath.c_str());
        return false;
      }
    }
  }

  return true;
}

BOOL VirtualLinker::linkFile(HookContext& context, LPCWSTR source, LPCWSTR destination,
                             unsigned int flags)
{
  try {
    auto writeGuard = HookContext::writeAccess("VirtualLinker::linkFile");

    if (!assertPathExists(context.redirectionTable(), destination)) {
      SetLastError(ERROR_PATH_NOT_FOUND);
      return FALSE;
    }

    const auto skipFileSuffixes = context.skipFileSuffixes();
    const std::string sourceU8 =
        ush::string_cast<std::string>(source, ush::CodePage::UTF8);

    if (fileNameInSkipSuffixes(sourceU8, skipFileSuffixes)) {
      return (flags & LINKFLAG_FAILIFSKIPPED) ? FALSE : TRUE;
    }

    auto res = context.redirectionTable().addFile(bfs::path(destination),
                                                  RedirectionDataLocal(sourceU8), 0,
                                                  !(flags & LINKFLAG_FAILIFEXISTS));

    if (shouldAddToInverseTree(sourceU8)) {
      const std::string destinationU8 =
          ush::string_cast<std::string>(destination, ush::CodePage::UTF8);
      context.inverseTable().addFile(bfs::path(source),
                                     RedirectionDataLocal(destinationU8), 0, true);
    }

    context.updateParameters();

    if (res.get() == nullptr) {
      SetLastError(ERROR_FILE_EXISTS);
      return FALSE;
    }
    return TRUE;
  } catch (const std::exception& e) {
    spdlog::get("usvfs")->error("failed to copy file {}", e.what());
    SetLastError(ERROR_INVALID_DATA);
    return FALSE;
  }
}

BOOL VirtualLinker::linkDirectoryStatic(HookContext& context, LPCWSTR source,
                                        LPCWSTR destination, unsigned int flags)
{
  try {
    auto writeGuard = HookContext::writeAccess("VirtualLinker::linkDirectoryStatic");

    if ((flags & LINKFLAG_FAILIFEXISTS) && winapi::ex::wide::fileExists(destination)) {
      SetLastError(ERROR_FILE_EXISTS);
      return FALSE;
    }

    // Check intermediate virtual/physical path once at entry.
    if (!assertPathExists(context.redirectionTable(), destination)) {
      SetLastError(ERROR_PATH_NOT_FOUND);
      return FALSE;
    }

    const std::string sourceU8WithSlash =
        ush::string_cast<std::string>(source, ush::CodePage::UTF8) + "\\";
    const std::string destU8WithSlash =
        ush::string_cast<std::string>(destination, ush::CodePage::UTF8) + "\\";
    const std::string_view destView(
        destU8WithSlash.data(),
        destU8WithSlash.empty() ? 0 : destU8WithSlash.size() - 1);

    const auto dirFlags  = static_cast<ush::TreeFlags>(ush::FLAG_DIRECTORY |
                                                       convertRedirectionFlags(flags));
    const bool overwrite = (flags & LINKFLAG_CREATETARGET) != 0;

    RedirectionTree::NodePtrT rootDirNode = context.redirectionTable().addDirectory(
        destination, RedirectionDataLocal(sourceU8WithSlash), dirFlags, overwrite);

    // When overwrite == false (Mod #2..Mod #N merging into an existing directory),
    // addDirectory returns an empty NodePtrT. Fall back to findNode so subsequent
    // mods are NEVER silently dropped.
    if (!rootDirNode) {
      context.redirectionTable().ensureUpToDate();
      context.redirectionTable().withReadLock([&]() {
        rootDirNode = std::as_const(context.redirectionTable())->findNode(destView);
      });
    }

    const bool hasRoot = (rootDirNode.get() != nullptr);
    rootDirNode.reset();

    if ((flags & LINKFLAG_RECURSIVE) != 0 && hasRoot) {
      const auto skipDirectories  = context.skipDirectories();
      const auto skipFileSuffixes = context.skipFileSuffixes();

      std::vector<uint8_t> scratchBuf(65536);
      std::vector<winapi::ex::wide::FileResult> dirResults;
      if (!linkDirectoryRecursive(context, std::wstring(source),
                                  std::wstring(destination), sourceU8WithSlash,
                                  destU8WithSlash, flags, skipDirectories,
                                  skipFileSuffixes, scratchBuf, dirResults)) {
        context.updateParameters();
        return FALSE;
      }
    }

    context.updateParameters();
    return TRUE;
  } catch (const std::exception& e) {
    spdlog::get("usvfs")->error("failed to copy file {}", e.what());
    SetLastError(ERROR_INVALID_DATA);
    return FALSE;
  }
}

}  // namespace usvfs
