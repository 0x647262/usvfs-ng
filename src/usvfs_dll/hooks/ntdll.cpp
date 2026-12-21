#include "ntdll.h"

#include <cstddef>
#include <cstring>
#include <limits>
#include <mutex>
#include <vector>

#include <boost/filesystem.hpp>

#include <addrtools.h>
#include <loghelpers.h>
#include <stringcast.h>
#include <stringutils.h>
#include <unicodestring.h>
#include <usvfs.h>

#include <vfs_path_policy.h>
#include <vfs_resolver.h>

#include "../hook_guard.h"
#include "../hookcallcontext.h"
#include "../hookcontext.h"
#include "../maptracker.h"
#include "../stringcast_boost.h"
#include "../vfs_mutation_service.h"
#include <directory_enumerator.h>

#include "kernel32.h"
#include <hooks/file_information_utils.h>

namespace usvfs
{
NtQueryFullAttributesFile_type orig_NtQueryFullAttributesFile = nullptr;
NtQueryAttributesFile_type orig_NtQueryAttributesFile         = nullptr;
NtQueryDirectoryFile_type orig_NtQueryDirectoryFile           = nullptr;
NtQueryDirectoryFileEx_type orig_NtQueryDirectoryFileEx       = nullptr;
NtQueryObject_type orig_NtQueryObject                         = nullptr;
NtQueryInformationFile_type orig_NtQueryInformationFile       = nullptr;
NtQueryInformationByName_type orig_NtQueryInformationByName   = nullptr;
NtSetInformationFile_type orig_NtSetInformationFile           = nullptr;
NtDeleteFile_type orig_NtDeleteFile                           = nullptr;
NtOpenFile_type orig_NtOpenFile                               = nullptr;
NtCreateFile_type orig_NtCreateFile                           = nullptr;
NtClose_type orig_NtClose                                     = nullptr;
NtTerminateProcess_type orig_NtTerminateProcess               = nullptr;
}  // namespace usvfs

namespace
{
inline NTSTATUS
callOrigNtQueryFullAttributesFile(POBJECT_ATTRIBUTES ObjectAttributes,
                                  PFILE_NETWORK_OPEN_INFORMATION FileInformation)
{
  return usvfs::orig_NtQueryFullAttributesFile
             ? usvfs::orig_NtQueryFullAttributesFile(ObjectAttributes, FileInformation)
             : ::NtQueryFullAttributesFile(ObjectAttributes, FileInformation);
}
inline NTSTATUS callOrigNtQueryAttributesFile(POBJECT_ATTRIBUTES ObjectAttributes,
                                              PFILE_BASIC_INFORMATION FileInformation)
{
  return usvfs::orig_NtQueryAttributesFile
             ? usvfs::orig_NtQueryAttributesFile(ObjectAttributes, FileInformation)
             : ::NtQueryAttributesFile(ObjectAttributes, FileInformation);
}
inline NTSTATUS callOrigNtQueryDirectoryFile(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, BOOLEAN ReturnSingleEntry,
    PUNICODE_STRING FileName, BOOLEAN RestartScan)
{
  return usvfs::orig_NtQueryDirectoryFile
             ? usvfs::orig_NtQueryDirectoryFile(
                   FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                   FileInformation, Length, FileInformationClass, ReturnSingleEntry,
                   FileName, RestartScan)
             : ::NtQueryDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext,
                                      IoStatusBlock, FileInformation, Length,
                                      FileInformationClass, ReturnSingleEntry, FileName,
                                      RestartScan);
}
inline NTSTATUS callOrigNtQueryDirectoryFileEx(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, ULONG QueryFlags,
    PUNICODE_STRING FileName)
{
  return usvfs::orig_NtQueryDirectoryFileEx
             ? usvfs::orig_NtQueryDirectoryFileEx(
                   FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                   FileInformation, Length, FileInformationClass, QueryFlags, FileName)
             : ::NtQueryDirectoryFileEx(FileHandle, Event, ApcRoutine, ApcContext,
                                        IoStatusBlock, FileInformation, Length,
                                        FileInformationClass, QueryFlags, FileName);
}
inline NTSTATUS callOrigNtQueryObject(HANDLE Handle,
                                      OBJECT_INFORMATION_CLASS ObjectInformationClass,
                                      PVOID ObjectInformation,
                                      ULONG ObjectInformationLength,
                                      PULONG ReturnLength)
{
  return usvfs::orig_NtQueryObject
             ? usvfs::orig_NtQueryObject(Handle, ObjectInformationClass,
                                         ObjectInformation, ObjectInformationLength,
                                         ReturnLength)
             : ::NtQueryObject(Handle, ObjectInformationClass, ObjectInformation,
                               ObjectInformationLength, ReturnLength);
}
inline NTSTATUS
callOrigNtQueryInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock,
                               PVOID FileInformation, ULONG Length,
                               FILE_INFORMATION_CLASS FileInformationClass)
{
  return usvfs::orig_NtQueryInformationFile
             ? usvfs::orig_NtQueryInformationFile(FileHandle, IoStatusBlock,
                                                  FileInformation, Length,
                                                  FileInformationClass)
             : ::NtQueryInformationFile(FileHandle, IoStatusBlock, FileInformation,
                                        Length, FileInformationClass);
}
inline NTSTATUS callOrigNtQueryInformationByName(
    POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass)
{
  return usvfs::orig_NtQueryInformationByName
             ? usvfs::orig_NtQueryInformationByName(ObjectAttributes, IoStatusBlock,
                                                    FileInformation, Length,
                                                    FileInformationClass)
             : ::NtQueryInformationByName(ObjectAttributes, IoStatusBlock,
                                          FileInformation, Length,
                                          FileInformationClass);
}
inline NTSTATUS
callOrigNtSetInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock,
                             PVOID FileInformation, ULONG Length,
                             FILE_INFORMATION_CLASS FileInformationClass)
{
  return usvfs::orig_NtSetInformationFile
             ? usvfs::orig_NtSetInformationFile(FileHandle, IoStatusBlock,
                                                FileInformation, Length,
                                                FileInformationClass)
             : ::NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation,
                                      Length, FileInformationClass);
}
inline NTSTATUS callOrigNtDeleteFile(POBJECT_ATTRIBUTES ObjectAttributes)
{
  return usvfs::orig_NtDeleteFile ? usvfs::orig_NtDeleteFile(ObjectAttributes)
                                  : ::NtDeleteFile(ObjectAttributes);
}
inline NTSTATUS callOrigNtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                                   POBJECT_ATTRIBUTES ObjectAttributes,
                                   PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess,
                                   ULONG OpenOptions)
{
  return usvfs::orig_NtOpenFile
             ? usvfs::orig_NtOpenFile(FileHandle, DesiredAccess, ObjectAttributes,
                                      IoStatusBlock, ShareAccess, OpenOptions)
             : ::NtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                            ShareAccess, OpenOptions);
}
inline NTSTATUS callOrigNtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                                     POBJECT_ATTRIBUTES ObjectAttributes,
                                     PIO_STATUS_BLOCK IoStatusBlock,
                                     PLARGE_INTEGER AllocationSize,
                                     ULONG FileAttributes, ULONG ShareAccess,
                                     ULONG CreateDisposition, ULONG CreateOptions,
                                     PVOID EaBuffer, ULONG EaLength)
{
  return usvfs::orig_NtCreateFile
             ? usvfs::orig_NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
                                        IoStatusBlock, AllocationSize, FileAttributes,
                                        ShareAccess, CreateDisposition, CreateOptions,
                                        EaBuffer, EaLength)
             : ::NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
                              IoStatusBlock, AllocationSize, FileAttributes,
                              ShareAccess, CreateDisposition, CreateOptions, EaBuffer,
                              EaLength);
}
inline NTSTATUS callOrigNtClose(HANDLE Handle)
{
  return usvfs::orig_NtClose ? usvfs::orig_NtClose(Handle) : ::NtClose(Handle);
}
inline NTSTATUS callOrigNtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus)
{
  return usvfs::orig_NtTerminateProcess
             ? usvfs::orig_NtTerminateProcess(ProcessHandle, ExitStatus)
             : ::NtTerminateProcess(ProcessHandle, ExitStatus);
}
}  // namespace

namespace ulog = usvfs::log;
namespace ush  = usvfs::shared;
namespace bfs  = boost::filesystem;

using usvfs::UnicodeString;

// flag definitions below are copied from winternl.h
#define FILE_SUPERSEDE 0x00000000
#define FILE_OPEN 0x00000001
#define FILE_CREATE 0x00000002
#define FILE_OPEN_IF 0x00000003
#define FILE_OVERWRITE 0x00000004
#define FILE_OVERWRITE_IF 0x00000005
#define FILE_MAXIMUM_DISPOSITION 0x00000005

class RedirectionInfo
{
public:
  UnicodeString path;
  bool redirected;

  RedirectionInfo() = default;
  RedirectionInfo(UnicodeString path, bool redirected) noexcept
      : path(std::move(path)), redirected(redirected)
  {}
};

UnicodeString CreateUnicodeString(const OBJECT_ATTRIBUTES* objectAttributes,
                                  const usvfs::HandlePathTracker& handlePaths)
{
  UnicodeString result;
  if (objectAttributes != nullptr) {
    result = handlePaths.lookup(objectAttributes->RootDirectory);
    if (objectAttributes->ObjectName != nullptr) {
      result.appendPath(objectAttributes->ObjectName);
    }
  }
  return result;
}

UnicodeString CreateUnicodeString(const OBJECT_ATTRIBUTES* objectAttributes)
{
  if (auto* state = usvfs::HookContext::tryProcessState()) {
    return CreateUnicodeString(objectAttributes, state->handlePaths());
  }
  UnicodeString result;
  if (objectAttributes != nullptr && objectAttributes->ObjectName != nullptr) {
    result.appendPath(objectAttributes->ObjectName);
  }
  return result;
}

std::ostream& operator<<(std::ostream& os, const _UNICODE_STRING& str)
{
  try {
    // TODO this does not correctly support surrogate pairs
    // since the size used here is the number of 16-bit characters in the buffer
    // whereas
    // toNarrow expects the actual number of characters.
    // It will always underestimate though, so worst case scenario we truncate
    // the string
    os << ush::string_cast<std::string>(str.Buffer, ush::CodePage::UTF8,
                                        str.Length / sizeof(WCHAR));
  } catch (const std::exception& e) {
    os << e.what();
  }

  return os;
}

std::ostream& operator<<(std::ostream& os, POBJECT_ATTRIBUTES attr)
{
  return operator<<(os, *attr->ObjectName);
}

bool maybeRemapVirtualCwd(const usvfs::HookContext::ConstPtr& context,
                          std::wstring_view dosPath, std::wstring& outVirtual)
{
  return context->processState().currentDirectory().isVirtualized() &&
         context->processState().currentDirectory().remapPhysicalPrefixToVirtual(
             dosPath, outVirtual);
}

bool maybeRemapVirtualCwd(usvfs::ProcessHookState* state, std::wstring_view dosPath,
                          std::wstring& outVirtual)
{
  return state != nullptr && state->currentDirectory().isVirtualized() &&
         state->currentDirectory().remapPhysicalPrefixToVirtual(dosPath, outVirtual);
}

bool isUntrackedRootDirectory(POBJECT_ATTRIBUTES objectAttributes)
{
  if (objectAttributes == nullptr || objectAttributes->RootDirectory == nullptr) {
    return false;
  }
  auto* state = usvfs::HookContext::tryProcessState();
  return state == nullptr ||
         state->handlePaths().lookup(objectAttributes->RootDirectory).size() == 0;
}

RedirectionInfo applyReroute(const usvfs::HookContext::ConstPtr& context,
                             const usvfs::HookCallContext& callContext,
                             const UnicodeString& inPath)
{
  RedirectionInfo result;
  result.redirected = false;

  if (callContext.active()) {
    const std::wstring_view rawView = inPath.view();
    const bool verbatim             = usvfs::core::hasNtPrefix(rawView);
    std::wstring_view stripped      = usvfs::core::stripNtPrefix(rawView);
    if (!stripped.empty()) {
      std::wstring canonical;
      if (usvfs::core::needsLexicalCanonicalize(stripped, verbatim)) {
        canonical = usvfs::core::canonicalizeLexical(stripped, verbatim);
        stripped  = canonical;
      }

      std::wstring remapped;
      if (maybeRemapVirtualCwd(context, stripped, remapped)) {
        stripped = remapped;
      }

      usvfs::TreeRedirectionStoreAdapter store(context->redirectionTable());
      usvfs::MapTrackerDeleteAdapter deletes(context->processState().deleteTracker());
      usvfs::core::VfsResolver resolver(store, deletes);
      auto decision = resolver.resolveExisting(stripped, stripped);
      if (decision.wasRerouted) {
        result.path       = usvfs::core::ensureNtPrefix(decision.targetPath);
        result.redirected = true;
      }
    }
  }
  return result;
}

RedirectionInfo applyReroute(const usvfs::CreateRerouter& rerouter)
{
  RedirectionInfo result;
  result.redirected = rerouter.wasRerouted();
  if (rerouter.fileName() != nullptr) {
    result.path = usvfs::core::ensureNtPrefix(rerouter.fileName());
  }
  return result;
}

RedirectionInfo applyReroute(const usvfs::HookContext::ConstPtr& context,
                             const usvfs::HookCallContext& callContext,
                             POBJECT_ATTRIBUTES inAttributes)
{
  return applyReroute(context, callContext, CreateUnicodeString(inAttributes));
}

// Something is trying to create a variety of files starting with "\Device\",
// such as "\Device\DeviceApi\Dev\Query", "\Device\MMCSS\MmThread",
// "\Device\DeviceApi\CMNotify", etc.
//
// This used to create a bunch of spurious "Device" and "MMCSS" folders when
// using Explorer++. Some of these names seem to part of PnP, others from the
// "Multimedia Class Scheduler Service".
//
// There's basically zero information on this stuff online.
//
// Regardless, these files ended up being rerouted, so they became something
// like C:\game\Data\Somewhere\Device\MMCSS\MmThread, which ended up being
// rerouted to overwrite and created as a fake path
// "overwrite\Somewhere\Device\MMCSS"
//
// These paths are weird, they feel like pipes or something. It's not clear how
// they should be reliably recognized, so this is a hardcoded check for any
// path that starts with "\Device\". These paths will be forwarded directly
// to NtCreateFile/NtOpenFile
//
bool isDeviceFile(std::wstring_view name)
{
  static const std::wstring_view DevicePrefix(L"\\Device\\");

  // starts with
  if (name.size() < DevicePrefix.size()) {
    return false;
  } else {
    return (_wcsnicmp(name.data(), DevicePrefix.data(), DevicePrefix.size()) == 0);
  }
}

inline std::string_view trimTrailingSlashUtf8(std::string_view p) noexcept
{
  while (p.size() > 3 && (p.back() == '\\' || p.back() == '/')) {
    p.remove_suffix(1);
  }
  return p;
}

inline void splitParentAndLeafUtf8(std::string_view path, std::string_view& outParent,
                                   std::string_view& outLeaf) noexcept
{
  const size_t sep = path.find_last_of("\\/");
  if (sep == std::string_view::npos) {
    outParent = ".";
    outLeaf   = path;
  } else if (sep == 2 && path.size() >= 3 && path[1] == ':') {
    outParent = path.substr(0, 3);
    outLeaf   = path.substr(3);
  } else if (sep == 0) {
    outParent = path.substr(0, 1);
    outLeaf   = path.substr(1);
  } else {
    outParent = path.substr(0, sep);
    outLeaf   = path.substr(sep + 1);
  }
}

void gatherVirtualEntries(const UnicodeString& dirName,
                          const usvfs::RedirectionTreeContainer& redir,
                          PUNICODE_STRING FileName, std::wstring_view passthroughDir,
                          usvfs::DirectorySearchInfo& info)
{
  const std::wstring_view dirView = usvfs::core::stripNtPrefix(dirName.view());
  usvfs::core::Utf8PathBuffer dirUtf8;
  const std::string_view dirPathU8 = dirUtf8.assign(dirView);

  std::string searchPattern = "*.*";
  if (FileName != nullptr && FileName->Buffer != nullptr && FileName->Length > 0) {
    const size_t wcharCount = FileName->Length / sizeof(WCHAR);
    searchPattern = ush::string_cast<std::string>(FileName->Buffer, ush::CodePage::UTF8,
                                                  wcharCount);
  }

  std::string passthroughU8NoSlash;
  std::string passthroughU8WithSlash;
  if (!passthroughDir.empty()) {
    usvfs::core::Utf8PathBuffer ptUtf8;
    const std::string_view ptView =
        trimTrailingSlashUtf8(ptUtf8.assign(passthroughDir));
    passthroughU8NoSlash.assign(ptView);
    passthroughU8WithSlash.assign(ptView);
    if (!passthroughU8WithSlash.empty() && passthroughU8WithSlash.back() != '\\' &&
        passthroughU8WithSlash.back() != '/') {
      passthroughU8WithSlash.push_back('\\');
    }
  }

  constexpr uint32_t kNoPrefix = usvfs::RedirectionTreeContainer::kNoPrefix;
  std::vector<usvfs::PreSplitDirectoryEntry> entries;
  std::string targetScratch;
  bool foundDir = false;
  redir.withReadLock([&]() {
    entries.clear();
    foundDir                 = false;
    uint32_t matchedPrefixId = kNoPrefix;
    uint32_t lastPrefixId    = kNoPrefix;
    std::wstring lastParentDirW;

    const usvfs::RedirectionTree* node = redir->findNodeRaw(dirPathU8);
    if (node == nullptr) {
      return;
    }
    foundDir = true;
    node->forEachDirectChildMatchingRaw(
        searchPattern, [&](const usvfs::RedirectionTree* subNode) {
          const auto& data = subNode->data();
          if ((!data.hasTarget() && !subNode->isDirectory()) ||
              subNode->hasFlag(usvfs::shared::FLAG_DUMMY)) {
            return;
          }

          const std::string_view vNameView = subNode->nameView();

          // Case A: interned prefix leaf file (99.9% of USVFS virtual files).
          if (data.linkTarget.empty() && data.prefixIndex != kNoPrefix) {
            const uint32_t pidx = data.prefixIndex;
            if (!passthroughU8WithSlash.empty()) {
              if (pidx == matchedPrefixId) {
                return;
              }
              const std::string_view pfx = redir.prefixAt(pidx);
              if (usvfs::shared::utf8CompareCaseInsensitive(
                      pfx, passthroughU8WithSlash) == 0) {
                matchedPrefixId = pidx;
                return;
              }
            }

            if (pidx != lastPrefixId) {
              lastParentDirW =
                  usvfs::core::utf8ToUtf16(trimTrailingSlashUtf8(redir.prefixAt(pidx)));
              lastPrefixId = pidx;
            }
            std::wstring leafW = usvfs::core::utf8ToUtf16(vNameView);
            entries.push_back({lastParentDirW, leafW, leafW});
            return;
          }

          // Case B: explicit linkTarget or directory node without prefix.
          std::string targetFallback;
          std::string_view resolvedTarget =
              usvfs::resolveTargetUtf8(redir, *subNode, targetScratch);
          if (resolvedTarget.empty()) {
            targetFallback = subNode->path().string();
            resolvedTarget = targetFallback;
          }
          resolvedTarget = trimTrailingSlashUtf8(resolvedTarget);

          std::string_view parentU8;
          std::string_view leafU8;
          splitParentAndLeafUtf8(resolvedTarget, parentU8, leafU8);

          if (!passthroughU8NoSlash.empty() &&
              usvfs::shared::utf8CompareCaseInsensitive(parentU8,
                                                        passthroughU8NoSlash) == 0 &&
              leafU8 == vNameView) {
            return;
          }

          entries.push_back({usvfs::core::utf8ToUtf16(parentU8),
                             usvfs::core::utf8ToUtf16(leafU8),
                             usvfs::core::utf8ToUtf16(vNameView)});
        });
  });
  if (!foundDir) {
    return;
  }
  if (!entries.empty()) {
    const bool isSelective =
        !(searchPattern.empty() || searchPattern == "*" || searchPattern == "*.*");
    info.enumerator.setPreSplitEntries(std::move(entries),
                                       /*shadowVirtualNames=*/true, isSelective);
  }
}

HANDLE openDirectoryViaOrigNtOpenFile(const std::wstring& dirPath)
{
  UnicodeString ntPath = usvfs::core::ensureNtPrefix(dirPath);
  OBJECT_ATTRIBUTES oa{};
  oa.Length        = sizeof(oa);
  oa.RootDirectory = nullptr;
  oa.ObjectName    = static_cast<PUNICODE_STRING>(ntPath);
  oa.Attributes    = OBJ_CASE_INSENSITIVE;
  IO_STATUS_BLOCK iosb{};
  HANDLE dirHandle = INVALID_HANDLE_VALUE;
  const NTSTATUS st =
      callOrigNtOpenFile(&dirHandle, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
  return (st >= 0 && dirHandle != nullptr) ? dirHandle : INVALID_HANDLE_VALUE;
}

void closeDirectoryViaOrigNtClose(HANDLE dirHandle)
{
  if (dirHandle != nullptr && dirHandle != INVALID_HANDLE_VALUE) {
    callOrigNtClose(dirHandle);
  }
}

bool lookupVfsIsDirectory(const usvfs::HookContext::ConstPtr& context,
                          std::wstring_view dosPath)
{
  if (dosPath.empty()) {
    return false;
  }
  usvfs::core::Utf8PathBuffer utf8Buf;
  const std::string_view utf8 = utf8Buf.assign(dosPath);
  bool isDir                  = false;
  context->redirectionTable().withReadLock([&]() {
    isDir                              = false;
    const usvfs::RedirectionTree* node = context->redirectionTable()->findNodeRaw(utf8);
    isDir                              = (node != nullptr && node->isDirectory());
  });
  return isDir;
}

NTSTATUS queryDirectoryCommon(HANDLE FileHandle, HANDLE Event,
                              PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
                              PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
                              ULONG Length, FILE_INFORMATION_CLASS FileInformationClass,
                              BOOLEAN ReturnSingleEntry, BOOLEAN RestartScan,
                              ULONG QueryFlags, PUNICODE_STRING FileName, bool isEx,
                              const char* funcName)
{
  std::shared_ptr<usvfs::DirectorySearchInfo> info;
  bool firstSearch = false;

  {  // scope to limit context lifetime
    usvfs::HookContext::ConstPtr context = READ_CONTEXT();
    auto& state                          = context->processState();
    info = state.directorySearches().getOrCreate(FileHandle, RestartScan != FALSE,
                                                 firstSearch);
  }

  std::lock_guard<std::mutex> infoLock(info->mutex);

  const bool isRestart = (RestartScan != FALSE) && !firstSearch;
  if (firstSearch || isRestart) {
    usvfs::HookContext::ConstPtr context = READ_CONTEXT();
    auto& state                          = context->processState();

    // Update saved pattern only when caller supplied one; on RestartScan with
    // FileName == nullptr, preserve the previous searchPattern.
    if (FileName != nullptr && FileName->Buffer != nullptr && FileName->Length > 0) {
      info->searchPattern =
          UnicodeString(FileName->Buffer, FileName->Length / sizeof(WCHAR));
    }

    if (firstSearch) {
      info->enumerator.setIoCallbacks(
          [](HANDLE dirHandle, PVOID buffer, ULONG bufferSize,
             FILE_INFORMATION_CLASS infoClass, BOOLEAN returnSingleEntry,
             PUNICODE_STRING fileName, BOOLEAN restartScan, ULONG_PTR& bytesReturned) {
            IO_STATUS_BLOCK iosb  = {};
            const NTSTATUS status = callOrigNtQueryDirectoryFile(
                dirHandle, nullptr, nullptr, nullptr, &iosb, buffer, bufferSize,
                infoClass, returnSingleEntry, fileName, restartScan);
            bytesReturned = iosb.Information;
            return status;
          },
          &openDirectoryViaOrigNtOpenFile, &closeDirectoryViaOrigNtClose);
    } else {
      info->enumerator.reset();
      info->regularComplete = false;
    }

    UnicodeString searchPath;
    std::wstring_view passthroughDir;
    std::wstring passthroughOwned;
    if (auto mappedSearch = state.searchHandles().lookup(FileHandle)) {
      searchPath = UnicodeString(mappedSearch->virtualPath.c_str());
      if (info->realDirHandle == INVALID_HANDLE_VALUE) {
        // Open directly via orig NtOpenFile to avoid Win32 prefix mismatch and
        // hook re-entry.
        info->realDirHandle = openDirectoryViaOrigNtOpenFile(mappedSearch->virtualPath);
      }
      if (info->realDirHandle == INVALID_HANDLE_VALUE &&
          !mappedSearch->redirectedPath.empty()) {
        passthroughOwned = std::move(mappedSearch->redirectedPath);
        passthroughDir   = usvfs::core::stripNtPrefix(passthroughOwned);
        while (passthroughDir.size() > 3 &&
               (passthroughDir.back() == L'\\' || passthroughDir.back() == L'/')) {
          passthroughDir.remove_suffix(1);
        }
      }
    } else {
      searchPath = state.handlePaths().lookup(FileHandle);
    }

    PUNICODE_STRING effectivePattern =
        (FileName != nullptr) ? FileName
                              : (info->searchPattern.size() > 0
                                     ? static_cast<PUNICODE_STRING>(info->searchPattern)
                                     : nullptr);
    gatherVirtualEntries(searchPath, context->redirectionTable(), effectivePattern,
                         passthroughDir, *info);

    if (!passthroughDir.empty()) {
      const auto skipSuffixesU8 = context->skipFileSuffixes();
      const auto skipDirsU8     = context->skipDirectories();
      if (!skipSuffixesU8.empty() || !skipDirsU8.empty()) {
        std::vector<std::wstring> skipSuffixesW;
        skipSuffixesW.reserve(skipSuffixesU8.size());
        for (const auto& s : skipSuffixesU8) {
          skipSuffixesW.push_back(usvfs::core::utf8ToUtf16(s));
        }
        std::vector<std::wstring> skipDirsW;
        skipDirsW.reserve(skipDirsU8.size());
        for (const auto& d : skipDirsU8) {
          skipDirsW.push_back(usvfs::core::utf8ToUtf16(d));
        }
        info->enumerator.setSkipFilters(std::move(skipSuffixesW), std::move(skipDirsW));
      }
    }
  }

  // Phase 1: stream real directory entries, skipping duplicates and shadowed names.
  BOOLEAN curRestart = RestartScan;
  ULONG curFlags     = QueryFlags;
  while (!info->regularComplete) {
    const HANDLE handle =
        info->realDirHandle != INVALID_HANDLE_VALUE ? info->realDirHandle : FileHandle;
    IO_STATUS_BLOCK iosb = {};
    const NTSTATUS subRes =
        (isEx && handle == FileHandle)
            ? callOrigNtQueryDirectoryFileEx(handle, Event, ApcRoutine, ApcContext,
                                             &iosb, FileInformation, Length,
                                             FileInformationClass, curFlags, FileName)
            : callOrigNtQueryDirectoryFile(
                  handle, Event, ApcRoutine, ApcContext, &iosb, FileInformation, Length,
                  FileInformationClass, ReturnSingleEntry, FileName, curRestart);
    curRestart = FALSE;
    curFlags &= ~SL_RESTART_SCAN;

    if (subRes == STATUS_SUCCESS && iosb.Information > 0) {
      if (!info->enumerator.hasPendingEntries() &&
          !info->enumerator.hasShadowedFiles() && !info->enumerator.hasSkipFilters()) {
        IoStatusBlock->Status      = STATUS_SUCCESS;
        IoStatusBlock->Information = iosb.Information;
        return STATUS_SUCCESS;
      }
      const ULONG compacted = info->enumerator.filterAndCompactRealBuffer(
          FileInformation, static_cast<ULONG>(iosb.Information), FileInformationClass);
      if (compacted > 0) {
        IoStatusBlock->Status      = STATUS_SUCCESS;
        IoStatusBlock->Information = compacted;
        return STATUS_SUCCESS;
      }
      // Entire batch was shadowed/duplicate; advance to the next real batch.
      continue;
    }

    if (subRes == STATUS_BUFFER_OVERFLOW || subRes == STATUS_INFO_LENGTH_MISMATCH) {
      IoStatusBlock->Status      = subRes;
      IoStatusBlock->Information = iosb.Information;
      return subRes;
    }

    info->regularComplete = true;
    if (info->realDirHandle != INVALID_HANDLE_VALUE) {
      callOrigNtClose(info->realDirHandle);
      info->realDirHandle = INVALID_HANDLE_VALUE;
    }
  }

  // Phase 2: batch-pack virtual directory entries with cached parent handle reuse.
  usvfs::FileInformationBufferWriter writer(FileInformation, Length,
                                            FileInformationClass);
  NTSTATUS res       = info->enumerator.fillBuffer(writer, ReturnSingleEntry != FALSE);
  ULONG bytesWritten = 0;
  if (res == STATUS_SUCCESS) {
    bytesWritten = writer.bytesWritten();
    if (Event != nullptr) {
      ::SetEvent(Event);
    }
  } else if (res == STATUS_NO_MORE_FILES) {
    res = firstSearch ? STATUS_NO_SUCH_FILE : STATUS_NO_MORE_FILES;
  }

  IoStatusBlock->Status      = res;
  IoStatusBlock->Information = bytesWritten;

  if (usvfs::log::isHooksDebugEnabled()) {
    const size_t numVirtualFiles = info->enumerator.pendingCount();
    if (numVirtualFiles > 0) {
      usvfs::log::CallLogger logger(funcName);
      logger
          .addParam("path",
                    usvfs::HookContext::tryProcessState()
                        ? usvfs::HookContext::tryProcessState()->handlePaths().lookup(
                              FileHandle)
                        : UnicodeString())
          .PARAM(FileInformationClass)
          .PARAM(FileName)
          .PARAM(numVirtualFiles)
          .PARAMWRAP(res);
    }
  }

  return res;
}

NTSTATUS WINAPI usvfs::hook_NtQueryDirectoryFile(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, BOOLEAN ReturnSingleEntry,
    PUNICODE_STRING FileName, BOOLEAN RestartScan)
{
  auto bypass = [&]() {
    return callOrigNtQueryDirectoryFile(
        FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, FileInformation,
        Length, FileInformationClass, ReturnSingleEntry, FileName, RestartScan);
  };

  return executeNtHook<MutExHookGroup::FIND_FILES, HookId::NtQueryDirectoryFile>(
      __MYFUNC__, bypass, [&](HookCallContext&) -> NTSTATUS {
        return queryDirectoryCommon(FileHandle, Event, ApcRoutine, ApcContext,
                                    IoStatusBlock, FileInformation, Length,
                                    FileInformationClass, ReturnSingleEntry,
                                    RestartScan, 0, FileName, false, __MYFUNC__);
      });
}

NTSTATUS WINAPI usvfs::hook_NtQueryDirectoryFileEx(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, ULONG QueryFlags,
    PUNICODE_STRING FileName)
{
  auto bypass = [&]() {
    return callOrigNtQueryDirectoryFileEx(FileHandle, Event, ApcRoutine, ApcContext,
                                          IoStatusBlock, FileInformation, Length,
                                          FileInformationClass, QueryFlags, FileName);
  };

  return executeNtHook<MutExHookGroup::FIND_FILES, HookId::NtQueryDirectoryFileEx>(
      __MYFUNC__, bypass, [&](HookCallContext&) -> NTSTATUS {
        return queryDirectoryCommon(
            FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, FileInformation,
            Length, FileInformationClass, (QueryFlags & SL_RETURN_SINGLE_ENTRY) != 0,
            (QueryFlags & SL_RESTART_SCAN) != 0, QueryFlags, FileName, true,
            __MYFUNC__);
      });
}

namespace
{
// Converts \??\X:\rest or \??\UNC\server\share\rest (or \\?\...) into the NT
// kernel device object name format returned by NtQueryObject(ObjectNameInformation).
bool resolveNtObjectDevicePath(std::wstring_view ntPath, std::wstring& outDevicePath)
{
  if (!usvfs::core::hasNtPrefix(ntPath)) {
    return false;
  }
  const std::wstring_view body = ntPath.substr(4);
  if (body.size() >= 4 &&
      usvfs::core::startsWithIgnoreCase<wchar_t>(body, LR"(UNC\)")) {
    outDevicePath = LR"(\Device\Mup\)";
    outDevicePath.append(body.substr(4));
    return true;
  }
  if (body.size() >= 3 &&
      ((body[0] >= L'A' && body[0] <= L'Z') || (body[0] >= L'a' && body[0] <= L'z')) &&
      body[1] == L':' && (body[2] == L'\\' || body[2] == L'/')) {
    WCHAR dosDrive[3] = {body[0], L':', L'\0'};
    WCHAR deviceName[MAX_PATH]{};
    if (::QueryDosDeviceW(dosDrive, deviceName, ARRAYSIZE(deviceName)) != 0) {
      outDevicePath.assign(deviceName);
      outDevicePath.push_back(L'\\');
      outDevicePath.append(body.substr(3));
      return true;
    }
  }
  return false;
}

// Extracts the FileNameInformation slice from \??\X:\rest (-> \rest) or
// \??\UNC\server\share\rest (-> \server\share\rest).
std::wstring_view ntFileNameInfoSlice(std::wstring_view ntPath) noexcept
{
  if (!usvfs::core::hasNtPrefix(ntPath)) {
    return {};
  }
  const std::wstring_view body = ntPath.substr(4);
  if (body.size() >= 4 &&
      usvfs::core::startsWithIgnoreCase<wchar_t>(body, LR"(UNC\)")) {
    return body.substr(3);
  }
  if (body.size() >= 3 &&
      ((body[0] >= L'A' && body[0] <= L'Z') || (body[0] >= L'a' && body[0] <= L'z')) &&
      body[1] == L':' && (body[2] == L'\\' || body[2] == L'/')) {
    return body.substr(2);
  }
  return {};
}
}  // namespace

DLLEXPORT NTSTATUS WINAPI usvfs::hook_NtQueryObject(
    HANDLE Handle, OBJECT_INFORMATION_CLASS ObjectInformationClass,
    PVOID ObjectInformation, ULONG ObjectInformationLength, PULONG ReturnLength)
{
  return executeNtHook<MutExHookGroup::FILE_ATTRIBUTES, HookId::NtQueryObject>(
      __MYFUNC__,
      [&]() {
        return callOrigNtQueryObject(Handle, ObjectInformationClass, ObjectInformation,
                                     ObjectInformationLength, ReturnLength);
      },
      [&](HookCallContext& callContext) -> NTSTATUS {
        PRE_REALCALL
        NTSTATUS res =
            callOrigNtQueryObject(Handle, ObjectInformationClass, ObjectInformation,
                                  ObjectInformationLength, ReturnLength);
        POST_REALCALL

        if ((res == STATUS_SUCCESS || res == STATUS_BUFFER_OVERFLOW ||
             (res == STATUS_INFO_LENGTH_MISMATCH && ReturnLength)) &&
            (ObjectInformationClass == ObjectNameInformation)) {
          auto context           = READ_CONTEXT();
          const auto trackerInfo = context->processState().handlePaths().lookup(Handle);
          const auto redir       = applyReroute(context, callContext, trackerInfo);

          OBJECT_NAME_INFORMATION* info =
              reinterpret_cast<OBJECT_NAME_INFORMATION*>(ObjectInformation);

          if (redir.redirected) {
            std::wstring devicePath;
            if (resolveNtObjectDevicePath(trackerInfo.view(), devicePath)) {
              const auto requiredLength =
                  sizeof(OBJECT_NAME_INFORMATION) + devicePath.size() * 2 + 2;
              if (ReturnLength != nullptr) {
                *ReturnLength = static_cast<ULONG>(requiredLength);
              }

              if (ObjectInformation == nullptr ||
                  ObjectInformationLength < requiredLength) {
                if (res != STATUS_INFO_LENGTH_MISMATCH) {
                  res = STATUS_BUFFER_OVERFLOW;
                }
              } else {
                const USHORT unicodeBufferLength = static_cast<USHORT>(std::min(
                    static_cast<unsigned long long>(std::numeric_limits<USHORT>::max()),
                    static_cast<unsigned long long>(ObjectInformationLength -
                                                    sizeof(OBJECT_NAME_INFORMATION))));
                LPWSTR unicodeBuffer =
                    reinterpret_cast<LPWSTR>(static_cast<LPSTR>(ObjectInformation) +
                                             sizeof(OBJECT_NAME_INFORMATION));

                wmemcpy_s(unicodeBuffer, unicodeBufferLength / sizeof(WCHAR),
                          devicePath.data(), devicePath.size());
                unicodeBuffer[devicePath.size()] = L'\0';

                info->Name.Buffer        = unicodeBuffer;
                info->Name.Length        = static_cast<USHORT>(devicePath.size() * 2);
                info->Name.MaximumLength = unicodeBufferLength;

                res = STATUS_SUCCESS;
              }
            }
          }

          if (usvfs::log::isHooksDebugEnabled()) {
            usvfs::log::CallLogger logger(__MYFUNC__);
            logger.PARAMWRAP(res)
                .PARAM(ObjectInformationLength)
                .addParam("return_length", ReturnLength ? *ReturnLength : -1)
                .addParam("tracker_path", trackerInfo)
                .PARAM(ObjectInformationClass)
                .PARAM(redir.redirected)
                .PARAM(redir.path);

            if (res == STATUS_SUCCESS && info != nullptr) {
              logger.addParam("name_info", info->Name);
            } else {
              logger.addParam("name_info", "");
            }
          }
        }

        return res;
      });
}

DLLEXPORT NTSTATUS WINAPI usvfs::hook_NtQueryInformationFile(
    HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
    ULONG Length, FILE_INFORMATION_CLASS FileInformationClass)
{
  return executeNtHook<MutExHookGroup::FILE_ATTRIBUTES, HookId::NtQueryInformationFile>(
      __MYFUNC__,
      [&]() {
        return callOrigNtQueryInformationFile(
            FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass);
      },
      [&](HookCallContext& callContext) -> NTSTATUS {
        PRE_REALCALL
        NTSTATUS res = callOrigNtQueryInformationFile(
            FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass);
        POST_REALCALL

        if (((res == STATUS_SUCCESS || res == STATUS_BUFFER_OVERFLOW) &&
             (FileInformationClass == FileNameInformation ||
              FileInformationClass == FileNormalizedNameInformation)) ||
            (res == STATUS_SUCCESS && FileInformationClass == FileAllInformation)) {
          auto context = READ_CONTEXT();
          const auto trackerInfo =
              context->processState().handlePaths().lookup(FileHandle);
          const auto redir = applyReroute(context, callContext, trackerInfo);

          ULONG prefixStructLength;
          FILE_NAME_INFORMATION* info;
          if (FileInformationClass == FileAllInformation) {
            info = &reinterpret_cast<FILE_ALL_INFORMATION*>(FileInformation)
                        ->NameInformation;
            prefixStructLength =
                static_cast<ULONG>(offsetof(FILE_ALL_INFORMATION, NameInformation) +
                                   offsetof(FILE_NAME_INFORMATION, FileName));
          } else {
            info = reinterpret_cast<FILE_NAME_INFORMATION*>(FileInformation);
            prefixStructLength =
                static_cast<ULONG>(offsetof(FILE_NAME_INFORMATION, FileName));
          }

          const std::wstring_view fileSlice = ntFileNameInfoSlice(trackerInfo.view());
          if (redir.redirected && FileInformation != nullptr && !fileSlice.empty()) {
            const size_t nameChars         = fileSlice.size();
            const size_t requiredNameBytes = nameChars * sizeof(WCHAR);
            const size_t requiredLength    = prefixStructLength + requiredNameBytes;
            LPCWSTR filenameFixed          = fileSlice.data();

            if (Length < requiredLength) {
              res = STATUS_BUFFER_OVERFLOW;
              if (Length >= prefixStructLength) {
                info->FileNameLength = static_cast<ULONG>(requiredNameBytes);
                const size_t availBytes =
                    (static_cast<size_t>(Length) - prefixStructLength) & ~size_t{1};
                const size_t copyBytes = std::min(requiredNameBytes, availBytes);
                if (copyBytes > 0) {
                  std::memcpy(info->FileName, filenameFixed, copyBytes);
                }
                if (IoStatusBlock != nullptr) {
                  IoStatusBlock->Status = STATUS_BUFFER_OVERFLOW;
                  IoStatusBlock->Information =
                      static_cast<ULONG_PTR>(prefixStructLength + copyBytes);
                }
              }
            } else {
              info->FileNameLength = static_cast<ULONG>(requiredNameBytes);
              std::memcpy(info->FileName, filenameFixed, requiredNameBytes);
              res = STATUS_SUCCESS;

              if (IoStatusBlock != nullptr) {
                IoStatusBlock->Status      = STATUS_SUCCESS;
                IoStatusBlock->Information = static_cast<ULONG_PTR>(requiredLength);
              }
            }
          }

          LOG_CALL()
              .PARAMWRAP(res)
              .addParam("tracker_path", trackerInfo)
              .PARAM(FileInformationClass)
              .PARAM(redir.redirected)
              .PARAM(redir.path)
              .addParam("name_info",
                        res == STATUS_SUCCESS
                            ? std::wstring{info->FileName,
                                           info->FileNameLength / sizeof(WCHAR)}
                            : std::wstring{});
        }

        return res;
      });
}

// Stack-allocated OBJECT_ATTRIBUTES override (eliminates heap `new OBJECT_ATTRIBUTES`).
struct AdjustedObjectAttributes
{
  OBJECT_ATTRIBUTES storage{};
  POBJECT_ATTRIBUTES ptr{nullptr};

  AdjustedObjectAttributes(RedirectionInfo& redirInfo,
                           POBJECT_ATTRIBUTES attributeTemplate) noexcept
  {
    if (redirInfo.redirected) {
      storage               = *attributeTemplate;
      storage.RootDirectory = nullptr;
      storage.ObjectName    = static_cast<PUNICODE_STRING>(redirInfo.path);
      ptr                   = &storage;
    } else {
      ptr = attributeTemplate;
    }
  }

  POBJECT_ATTRIBUTES get() const noexcept { return ptr; }
};

#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_PATH_NOT_FOUND
#define STATUS_OBJECT_PATH_NOT_FOUND ((NTSTATUS)0xC000003AL)
#endif

namespace
{
inline std::wstring_view ntParentPathOf(std::wstring_view dosPath) noexcept
{
  if (dosPath.size() >= 2 && dosPath.size() <= 3 && dosPath[1] == L':') {
    return {};
  }
  while (dosPath.size() > 3 && (dosPath.back() == L'\\' || dosPath.back() == L'/')) {
    dosPath.remove_suffix(1);
  }
  const size_t sep = dosPath.find_last_of(L"\\/");
  if (sep == std::wstring_view::npos) {
    return {};
  }
  if (sep == 2 && dosPath.size() >= 3 && dosPath[1] == L':') {
    return dosPath.substr(0, 3);
  }
  return dosPath.substr(0, sep);
}

// Converts STATUS_OBJECT_PATH_NOT_FOUND -> STATUS_OBJECT_NAME_NOT_FOUND when the
// real or virtual parent directory exists, so GetFileAttributes[Ex][A/W] and
// GetFileInformationByName natively return ERROR_FILE_NOT_FOUND without Win32 hooks.
NTSTATUS fixObjectPathNotFound(NTSTATUS res,
                               const usvfs::HookContext::ConstPtr& readCtx,
                               const usvfs::HookCallContext& callContext,
                               const UnicodeString& inPath, bool wasRedirected)
{
  if (res != STATUS_OBJECT_PATH_NOT_FOUND) {
    return res;
  }
  std::wstring_view dosPath = usvfs::core::stripNtPrefix(inPath.view());
  std::wstring canonicalDos;
  if (usvfs::core::needsLexicalCanonicalize(dosPath)) {
    canonicalDos = usvfs::core::canonicalizeLexical(dosPath);
    dosPath      = canonicalDos;
  }
  std::wstring remappedDos;
  if (maybeRemapVirtualCwd(readCtx, dosPath, remappedDos)) {
    dosPath = remappedDos;
  }
  const std::wstring_view parent = ntParentPathOf(dosPath);
  if (parent.empty()) {
    return res;
  }

  auto realParentIsDir = [](std::wstring_view p) -> bool {
    UnicodeString ntParent = usvfs::core::ensureNtPrefix(p);
    OBJECT_ATTRIBUTES oa{};
    oa.Length     = sizeof(oa);
    oa.ObjectName = static_cast<PUNICODE_STRING>(ntParent);
    oa.Attributes = OBJ_CASE_INSENSITIVE;
    FILE_BASIC_INFORMATION fbi{};
    const NTSTATUS st = callOrigNtQueryAttributesFile(&oa, &fbi);
    return st >= 0 && (fbi.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  };

  if (wasRedirected && realParentIsDir(parent)) {
    return STATUS_OBJECT_NAME_NOT_FOUND;
  }

  const std::wstring parentStr(parent);
  const std::wstring canonicalParent = usvfs::core::canonicalizeLexical(parentStr);
  usvfs::RerouteW rerouteParent      = usvfs::RerouteW::createCanonical(
      readCtx, callContext, parentStr, canonicalParent);
  if (rerouteParent.wasRerouted() && realParentIsDir(rerouteParent.fileName())) {
    return STATUS_OBJECT_NAME_NOT_FOUND;
  }
  return res;
}
}  // namespace

DLLEXPORT NTSTATUS WINAPI usvfs::hook_NtQueryInformationByName(
    POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass)
{
  return executeNtHook<MutExHookGroup::FILE_ATTRIBUTES,
                       HookId::NtQueryInformationByName>(
      __MYFUNC__,
      [&]() {
        return callOrigNtQueryInformationByName(ObjectAttributes, IoStatusBlock,
                                                FileInformation, Length,
                                                FileInformationClass);
      },
      [&](HookCallContext& callContext) -> NTSTATUS {
        if (isUntrackedRootDirectory(ObjectAttributes)) {
          return callOrigNtQueryInformationByName(ObjectAttributes, IoStatusBlock,
                                                  FileInformation, Length,
                                                  FileInformationClass);
        }
        const UnicodeString inPath = CreateUnicodeString(ObjectAttributes);
        auto readCtx               = READ_CONTEXT();
        RedirectionInfo redir      = applyReroute(readCtx, callContext, inPath);

        NTSTATUS res = STATUS_SUCCESS;
        if (redir.redirected) {
          AdjustedObjectAttributes newObjectAttributes(redir, ObjectAttributes);

          PRE_REALCALL
          res = callOrigNtQueryInformationByName(newObjectAttributes.get(),
                                                 IoStatusBlock, FileInformation, Length,
                                                 FileInformationClass);
          POST_REALCALL

          res = fixObjectPathNotFound(res, readCtx, callContext, inPath, true);

          LOG_CALL()
              .PARAMWRAP(res)
              .addParam("input_path", *ObjectAttributes->ObjectName)
              .addParam("reroute_path", redir.path);
        } else {
          PRE_REALCALL
          res = callOrigNtQueryInformationByName(ObjectAttributes, IoStatusBlock,
                                                 FileInformation, Length,
                                                 FileInformationClass);
          POST_REALCALL

          res = fixObjectPathNotFound(res, readCtx, callContext, inPath, false);
        }

        return res;
      });
}

DLLEXPORT NTSTATUS WINAPI usvfs::hook_NtSetInformationFile(
    HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
    ULONG Length, FILE_INFORMATION_CLASS FileInformationClass)
{
  auto bypass = [&]() {
    return callOrigNtSetInformationFile(FileHandle, IoStatusBlock, FileInformation,
                                        Length, FileInformationClass);
  };

  if (FileInformation == nullptr) {
    return bypass();
  }

  const bool isDisposition = (FileInformationClass == FileDispositionInformation ||
                              FileInformationClass == FileDispositionInformationEx);
  const bool isRename      = (FileInformationClass == FileRenameInformation ||
                              FileInformationClass == FileRenameInformationEx);

  if (!isDisposition && !isRename) {
    return bypass();
  }

  auto queryHandleIsDirectory = [&](HANDLE handle, bool& outIsDir) -> bool {
    FILE_STANDARD_INFORMATION stdInfo{};
    IO_STATUS_BLOCK iosb{};
    const NTSTATUS qRes = callOrigNtQueryInformationFile(
        handle, &iosb, &stdInfo, sizeof(stdInfo), FileStandardInformation);
    if (qRes >= 0) {
      outIsDir = (stdInfo.Directory != FALSE);
      return true;
    }
    return false;
  };

  if (isDisposition) {
    return executeNtHook<MutExHookGroup::DELETE_FILE, HookId::NtSetInformationFile>(
        __MYFUNC__, bypass, [&](HookCallContext& callContext) -> NTSTATUS {
          bool requestingDelete = false;
          bool posixDelete      = false;
          if (FileInformationClass == FileDispositionInformation &&
              Length >= sizeof(FILE_DISPOSITION_INFORMATION)) {
            requestingDelete =
                reinterpret_cast<const FILE_DISPOSITION_INFORMATION*>(FileInformation)
                    ->DeleteFile != FALSE;
          } else if (FileInformationClass == FileDispositionInformationEx &&
                     Length >= sizeof(FILE_DISPOSITION_INFORMATION_EX)) {
            const ULONG flags =
                reinterpret_cast<const FILE_DISPOSITION_INFORMATION_EX*>(
                    FileInformation)
                    ->Flags;
            requestingDelete = (flags & FILE_DISPOSITION_DELETE) != 0;
            posixDelete      = (flags & FILE_DISPOSITION_POSIX_SEMANTICS) != 0;
          }

          bool isDir     = false;
          bool haveIsDir = false;
          if (requestingDelete && posixDelete) {
            haveIsDir = queryHandleIsDirectory(FileHandle, isDir);
          }

          PRE_REALCALL
          NTSTATUS res = bypass();
          POST_REALCALL

          if (res >= 0) {
            if (!requestingDelete) {
              // Cancel any deferred delete on this handle (non-POSIX un-delete).
              READ_CONTEXT()->processState().handlePaths().markPendingDelete(FileHandle,
                                                                             false);
            } else if (posixDelete) {
              // POSIX semantics unlink immediately; update the VFS tree now.
              // Scope readCtx tightly so the shared SRWLOCK is released BEFORE
              // acquiring WRITE_CONTEXT() (exclusive SRWLOCK) on the same thread.
              std::wstring dosPath;
              RerouteW reroute;
              {
                auto readCtx = READ_CONTEXT();
                readCtx->processState().handlePaths().markPendingDelete(FileHandle,
                                                                        false);
                const UnicodeString virtPath =
                    readCtx->processState().handlePaths().lookup(FileHandle);
                if (virtPath.size() > 0) {
                  dosPath.assign(usvfs::core::stripNtPrefix(virtPath.view()));
                  if (!dosPath.empty()) {
                    std::wstring remapped;
                    if (maybeRemapVirtualCwd(readCtx, dosPath, remapped)) {
                      dosPath = std::move(remapped);
                    }
                    if (!haveIsDir) {
                      isDir = lookupVfsIsDirectory(readCtx, dosPath);
                    }
                    reroute = RerouteW::create(readCtx, callContext, dosPath.c_str());
                  }
                }
              }
              if (!dosPath.empty()) {
                reroute.removeMapping(WRITE_CONTEXT(), isDir);
                if (reroute.wasRerouted()) {
                  LOG_CALL()
                      .PARAM(dosPath)
                      .PARAM(reroute.fileName())
                      .PARAM(FileInformationClass)
                      .PARAMWRAP(res);
                }
              }
            } else {
              // Standard/non-POSIX disposition: defer VFS removal until NtClose
              // succeeds so DeleteFile=TRUE followed by DeleteFile=FALSE works.
              READ_CONTEXT()->processState().handlePaths().markPendingDelete(FileHandle,
                                                                             true);
            }
          }

          return res;
        });
  }

  // FileRenameInformation / FileRenameInformationEx
  return executeNtHook<MutExHookGroup::SHELL_FILEOP, HookId::NtSetInformationFile>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> NTSTATUS {
        constexpr size_t kRenameHeaderSize =
            offsetof(FILE_RENAME_INFORMATION_EX, FileName);
        if (Length < kRenameHeaderSize) {
          return bypass();
        }

        const auto* renameInfo =
            reinterpret_cast<const FILE_RENAME_INFORMATION_EX*>(FileInformation);
        if (static_cast<size_t>(renameInfo->FileNameLength) >
                static_cast<size_t>(Length) - kRenameHeaderSize ||
            renameInfo->FileNameLength > std::numeric_limits<USHORT>::max()) {
          return bypass();
        }

        UnicodeString srcNtPath;
        UnicodeString destNtPath;
        {
          auto readContext = READ_CONTEXT();
          srcNtPath = readContext->processState().handlePaths().lookup(FileHandle);
          const size_t nameChars = renameInfo->FileNameLength / sizeof(WCHAR);
          std::wstring_view rawName(renameInfo->FileName, nameChars);

          if (renameInfo->RootDirectory != nullptr) {
            destNtPath = readContext->processState().handlePaths().lookup(
                renameInfo->RootDirectory);
            // Strip leading backslash(es) when appending to a RootDirectory path so
            // we never form a malformed double-rooted path.
            while (!rawName.empty() &&
                   (rawName.front() == L'\\' || rawName.front() == L'/')) {
              rawName.remove_prefix(1);
            }
          } else if (!rawName.empty() &&
                     rawName.find_first_of(L"\\/:") == std::wstring_view::npos &&
                     srcNtPath.size() > 0) {
            // Leaf-only relative rename: anchor against source handle's parent dir
            // instead of letting rerouteNew use GetCurrentDirectoryW().
            const std::wstring_view srcView = srcNtPath.view();
            const size_t sep                = srcView.find_last_of(L"\\/");
            if (sep != std::wstring_view::npos) {
              destNtPath = UnicodeString(srcView.data(), sep);
            }
          }

          if (!rawName.empty()) {
            UNICODE_STRING rel{};
            rel.Buffer        = const_cast<PWSTR>(rawName.data());
            rel.Length        = static_cast<USHORT>(rawName.size() * sizeof(WCHAR));
            rel.MaximumLength = rel.Length;
            destNtPath.appendPath(&rel);
          }
        }

        const std::wstring destDosPath(usvfs::core::stripNtPrefix(destNtPath.view()));
        if (destDosPath.empty()) {
          return bypass();
        }

        const bool replaceIfExists =
            (FileInformationClass == FileRenameInformationEx)
                ? ((renameInfo->Flags & FILE_RENAME_REPLACE_IF_EXISTS) != 0)
                : (renameInfo->ReplaceIfExists != FALSE);

        bool isDir = false;
        if (!queryHandleIsDirectory(FileHandle, isDir) && srcNtPath.size() > 0) {
          isDir = lookupVfsIsDirectory(READ_CONTEXT(),
                                       usvfs::core::stripNtPrefix(srcNtPath.view()));
        }

        CreateRerouter writeReroute;
        const bool callOriginal =
            writeReroute.rerouteNew(READ_CONTEXT(), callContext, destDosPath.c_str(),
                                    replaceIfExists, "hook_NtSetInformationFile");
        if (!callOriginal) {
          const DWORD err = callContext.lastError();
          const NTSTATUS failStatus =
              (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS)
                  ? STATUS_OBJECT_NAME_COLLISION
                  : STATUS_ACCESS_DENIED;
          if (IoStatusBlock != nullptr) {
            IoStatusBlock->Status      = failStatus;
            IoStatusBlock->Information = 0;
          }
          return failStatus;
        }

        NTSTATUS res = STATUS_SUCCESS;
        std::vector<uint8_t> rewrittenBuf;
        PVOID infoToPass = FileInformation;
        ULONG lenToPass  = Length;
        if (writeReroute.wasRerouted() && writeReroute.fileName() != nullptr) {
          const UnicodeString reroutedNtPath =
              usvfs::core::ensureNtPrefix(writeReroute.fileName());
          const size_t newNameBytes = reroutedNtPath.size() * sizeof(WCHAR);
          rewrittenBuf.resize(kRenameHeaderSize + newNameBytes);
          std::memcpy(rewrittenBuf.data(), renameInfo, kRenameHeaderSize);
          auto* newInfo =
              reinterpret_cast<FILE_RENAME_INFORMATION_EX*>(rewrittenBuf.data());
          newInfo->RootDirectory  = nullptr;
          newInfo->FileNameLength = static_cast<ULONG>(newNameBytes);
          if (newNameBytes > 0) {
            std::memcpy(newInfo->FileName, static_cast<LPCWSTR>(reroutedNtPath),
                        newNameBytes);
          }
          infoToPass = rewrittenBuf.data();
          lenToPass  = static_cast<ULONG>(rewrittenBuf.size());
        }

        PRE_REALCALL
        res = callOrigNtSetInformationFile(FileHandle, IoStatusBlock, infoToPass,
                                           lenToPass, FileInformationClass);
        POST_REALCALL

        // Cross-drive VFS redirect fallback when rename spans devices.
        if (res == STATUS_NOT_SAME_DEVICE && srcNtPath.size() > 0) {
          const std::wstring srcDosPath(usvfs::core::stripNtPrefix(srcNtPath.view()));
          RerouteW srcReroute =
              RerouteW::create(READ_CONTEXT(), callContext, srcDosPath.c_str());
          if ((srcReroute.wasRerouted() || writeReroute.wasRerouted()) &&
              srcReroute.fileName() != nullptr && writeReroute.fileName() != nullptr) {
            const DWORD moveFlags = MOVEFILE_COPY_ALLOWED |
                                    (replaceIfExists ? MOVEFILE_REPLACE_EXISTING : 0);
            BOOL moved            = FALSE;
            {
              FunctionGroupLock lock(MutExHookGroup::ALL_GROUPS);
              if (isDir) {
                moved = VfsMutationService::moveDirectoryAcrossDrives(
                    srcReroute.fileName(), writeReroute.fileName(), callContext);
              } else {
                moved = usvfs::orig_MoveFileExW(srcReroute.fileName(),
                                                writeReroute.fileName(), moveFlags);
              }
            }
            if (moved) {
              res = STATUS_SUCCESS;
              if (IoStatusBlock != nullptr) {
                IoStatusBlock->Status      = STATUS_SUCCESS;
                IoStatusBlock->Information = 0;
              }
            }
          }
        }

        writeReroute.updateResult(callContext, res >= 0);

        if (res >= 0) {
          if (srcNtPath.size() > 0) {
            const std::wstring srcDosPath(usvfs::core::stripNtPrefix(srcNtPath.view()));
            if (!srcDosPath.empty()) {
              RerouteW readReroute =
                  RerouteW::create(READ_CONTEXT(), callContext, srcDosPath.c_str());
              readReroute.removeMapping(WRITE_CONTEXT(), isDir);
            }
          }

          if (writeReroute.newReroute()) {
            if (isDir) {
              RerouteW::addDirectoryMapping(WRITE_CONTEXT(), bfs::path(destDosPath),
                                            bfs::path(writeReroute.fileName()));
            } else {
              writeReroute.insertMapping(WRITE_CONTEXT());
            }
          }

          const UnicodeString trackedDest = usvfs::core::ensureNtPrefix(destDosPath);
          READ_CONTEXT()->processState().handlePaths().insert(FileHandle, trackedDest);
        }

        if (writeReroute.wasRerouted() || writeReroute.changedError()) {
          LOG_CALL()
              .PARAM(destDosPath)
              .PARAM(writeReroute.fileName())
              .PARAM(FileInformationClass)
              .PARAMWRAP(res);
        }

        return res;
      });
}

#ifndef FILE_OPEN_BY_FILE_ID
#define FILE_OPEN_BY_FILE_ID 0x00002000
#endif

NTSTATUS ntdll_mess_NtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                               POBJECT_ATTRIBUTES ObjectAttributes,
                               PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess,
                               ULONG OpenOptions, UnicodeString& outResolvedPath)
{
  using namespace usvfs;

  if ((OpenOptions & FILE_OPEN_BY_FILE_ID) != 0) {
    return callOrigNtOpenFile(FileHandle, DesiredAccess, ObjectAttributes,
                              IoStatusBlock, ShareAccess, OpenOptions);
  }

  return executeNtHook<MutExHookGroup::OPEN_FILE, HookId::NtOpenFile>(
      __MYFUNC__,
      [&]() {
        return callOrigNtOpenFile(FileHandle, DesiredAccess, ObjectAttributes,
                                  IoStatusBlock, ShareAccess, OpenOptions);
      },
      [&](HookCallContext& callContext) -> NTSTATUS {
        NTSTATUS res = STATUS_NO_SUCH_FILE;

        bool storePath = false;
        if (((OpenOptions & FILE_DIRECTORY_FILE) != 0UL) &&
            ((OpenOptions & FILE_OPEN_FOR_BACKUP_INTENT) != 0UL)) {
          storePath = true;
        }

        auto readContext = READ_CONTEXT();
        if (ObjectAttributes != nullptr && ObjectAttributes->RootDirectory != nullptr) {
          UnicodeString rootPath = readContext->processState().handlePaths().lookup(
              ObjectAttributes->RootDirectory);
          if (rootPath.size() == 0) {
            return callOrigNtOpenFile(FileHandle, DesiredAccess, ObjectAttributes,
                                      IoStatusBlock, ShareAccess, OpenOptions);
          }
        }

        outResolvedPath = CreateUnicodeString(ObjectAttributes);

        if (isDeviceFile(static_cast<LPCWSTR>(outResolvedPath))) {
          return callOrigNtOpenFile(FileHandle, DesiredAccess, ObjectAttributes,
                                    IoStatusBlock, ShareAccess, OpenOptions);
        }

        if (outResolvedPath.size() == 0) {
          return callOrigNtOpenFile(FileHandle, DesiredAccess, ObjectAttributes,
                                    IoStatusBlock, ShareAccess, OpenOptions);
        }

        {
          std::wstring remapped;
          if (maybeRemapVirtualCwd(readContext,
                                   usvfs::core::stripNtPrefix(outResolvedPath.view()),
                                   remapped)) {
            outResolvedPath = usvfs::core::ensureNtPrefix(remapped);
          }
        }

        try {
          RedirectionInfo redir =
              applyReroute(readContext, callContext, outResolvedPath);
          AdjustedObjectAttributes adjustedAttributes(redir, ObjectAttributes);

          PRE_REALCALL
          res = callOrigNtOpenFile(FileHandle, DesiredAccess, adjustedAttributes.get(),
                                   IoStatusBlock, ShareAccess, OpenOptions);
          POST_REALCALL
          if (SUCCEEDED(res) && storePath && redir.redirected) {
            auto normStrip = [](std::wstring_view p) noexcept {
              p = usvfs::core::stripNtPrefix(p);
              while (p.size() > 3 && (p.back() == L'\\' || p.back() == L'/')) {
                p.remove_suffix(1);
              }
              return p;
            };
            const std::wstring_view origStripped  = normStrip(outResolvedPath.view());
            const std::wstring_view redirStripped = normStrip(redir.path.view());
            const bool isIdentity =
                origStripped.size() == redirStripped.size() &&
                usvfs::core::startsWithIgnoreCase<wchar_t>(origStripped, redirStripped);
            if (!isIdentity) {
              readContext->processState().searchHandles().insert(
                  *FileHandle, static_cast<LPCWSTR>(outResolvedPath),
                  static_cast<LPCWSTR>(redir.path));
            }
          }

          if (redir.redirected) {
            LOG_CALL()
                .addParam("source", ObjectAttributes)
                .addParam("rerouted", adjustedAttributes.get())
                .PARAM(*FileHandle)
                .PARAM(OpenOptions)
                .PARAMWRAP(res);
          }
        } catch (const std::exception&) {
          PRE_REALCALL
          res = callOrigNtOpenFile(FileHandle, DesiredAccess, ObjectAttributes,
                                   IoStatusBlock, ShareAccess, OpenOptions);
          POST_REALCALL
        }
        return res;
      });
}

namespace
{
bool isTrackableFilePath(std::wstring_view ntPath) noexcept
{
  // Strict NT drive/UNC allowlist:
  //   \??\<A-Z>:\...  or  \\?\<A-Z>:\...
  //   \??\UNC\<name>  or  \\?\UNC\<name>
  // Rejects bare volume handles (\??\C:), reserved DOS names (\??\CON, \??\NUL,
  // \??\COM1, etc.), all \Device\* objects, and relative paths from untracked
  // RootDirectory handles.
  if (!usvfs::core::hasNtPrefix(ntPath)) {
    return false;
  }
  const std::wstring_view body = ntPath.substr(4);
  if (body.size() >= 3 &&
      ((body[0] >= L'A' && body[0] <= L'Z') || (body[0] >= L'a' && body[0] <= L'z')) &&
      body[1] == L':' && (body[2] == L'\\' || body[2] == L'/')) {
    return true;
  }
  if (body.size() > 4 && usvfs::core::startsWithIgnoreCase<wchar_t>(body, LR"(UNC\)")) {
    return true;
  }
  return false;
}
}  // namespace

#ifndef FILE_DELETE_ON_CLOSE
#define FILE_DELETE_ON_CLOSE 0x00001000
#endif

NTSTATUS WINAPI usvfs::hook_NtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                                       POBJECT_ATTRIBUTES ObjectAttributes,
                                       PIO_STATUS_BLOCK IoStatusBlock,
                                       ULONG ShareAccess, ULONG OpenOptions)
{
  UnicodeString resolvedPath;
  NTSTATUS res =
      ntdll_mess_NtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
                            ShareAccess, OpenOptions, resolvedPath);
  if (res >= 0 && ObjectAttributes && FileHandle &&
      (OpenOptions & FILE_OPEN_BY_FILE_ID) == 0 &&
      !usvfs::g_HooksDisabled.load(std::memory_order_relaxed)) {
    if (auto* state = usvfs::HookContext::tryProcessState()) {
      bool tracked = false;
      if (resolvedPath.size() > 0) {
        if (isTrackableFilePath(resolvedPath.view())) {
          state->handlePaths().insert(*FileHandle, resolvedPath);
          tracked = true;
        }
      } else {
        UnicodeString ntPath =
            CreateUnicodeString(ObjectAttributes, state->handlePaths());
        std::wstring remapped;
        if (maybeRemapVirtualCwd(state, usvfs::core::stripNtPrefix(ntPath.view()),
                                 remapped)) {
          ntPath = usvfs::core::ensureNtPrefix(remapped);
        }
        if (isTrackableFilePath(ntPath.view())) {
          state->handlePaths().insert(*FileHandle, ntPath);
          tracked = true;
        }
      }
      if (tracked) {
        state->handlePaths().markPendingDelete(
            *FileHandle, (OpenOptions & FILE_DELETE_ON_CLOSE) != 0);
      }
    }
  }
  return res;
}

namespace
{
NTSTATUS win32ErrorToNtStatus(DWORD err) noexcept
{
  switch (err) {
  case ERROR_FILE_EXISTS:
  case ERROR_ALREADY_EXISTS:
    return ((NTSTATUS)0xC0000035L);  // STATUS_OBJECT_NAME_COLLISION
  case ERROR_ACCESS_DENIED:
    return ((NTSTATUS)0xC0000022L);  // STATUS_ACCESS_DENIED
  case ERROR_PATH_NOT_FOUND:
    return STATUS_OBJECT_PATH_NOT_FOUND;
  case ERROR_FILE_NOT_FOUND:
    return STATUS_OBJECT_NAME_NOT_FOUND;
  default:
    return ((NTSTATUS)0xC000000DL);  // STATUS_INVALID_PARAMETER
  }
}
}  // namespace

NTSTATUS ntdll_mess_NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                                 POBJECT_ATTRIBUTES ObjectAttributes,
                                 PIO_STATUS_BLOCK IoStatusBlock,
                                 PLARGE_INTEGER AllocationSize, ULONG FileAttributes,
                                 ULONG ShareAccess, ULONG CreateDisposition,
                                 ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength,
                                 UnicodeString& outResolvedPath)
{
  using namespace usvfs;

  if ((CreateOptions & FILE_OPEN_BY_FILE_ID) != 0) {
    return callOrigNtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
                                IoStatusBlock, AllocationSize, FileAttributes,
                                ShareAccess, CreateDisposition, CreateOptions, EaBuffer,
                                EaLength);
  }

  return executeNtHook<MutExHookGroup::OPEN_FILE, HookId::NtCreateFile>(
      __MYFUNC__,
      [&]() {
        return callOrigNtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
                                    IoStatusBlock, AllocationSize, FileAttributes,
                                    ShareAccess, CreateDisposition, CreateOptions,
                                    EaBuffer, EaLength);
      },
      [&](HookCallContext& callContext) -> NTSTATUS {
        if (isUntrackedRootDirectory(ObjectAttributes)) {
          return callOrigNtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
                                      IoStatusBlock, AllocationSize, FileAttributes,
                                      ShareAccess, CreateDisposition, CreateOptions,
                                      EaBuffer, EaLength);
        }
        NTSTATUS res    = STATUS_NO_SUCH_FILE;
        outResolvedPath = CreateUnicodeString(ObjectAttributes);
        LPCWSTR inPathW = static_cast<LPCWSTR>(outResolvedPath);

        if (outResolvedPath.size() == 0) {
          if (ObjectAttributes != nullptr && ObjectAttributes->ObjectName != nullptr &&
              ObjectAttributes->ObjectName->Buffer != nullptr) {
            spdlog::get("hooks")->info(
                "failed to set from handle: {0}",
                ush::string_cast<std::string>(ObjectAttributes->ObjectName->Buffer));
          }
          return callOrigNtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
                                      IoStatusBlock, AllocationSize, FileAttributes,
                                      ShareAccess, CreateDisposition, CreateOptions,
                                      EaBuffer, EaLength);
        }

        if (isDeviceFile(inPathW)) {
          return callOrigNtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
                                      IoStatusBlock, AllocationSize, FileAttributes,
                                      ShareAccess, CreateDisposition, CreateOptions,
                                      EaBuffer, EaLength);
        }

        DWORD convertedDisposition = OPEN_EXISTING;
        switch (CreateDisposition) {
        case FILE_SUPERSEDE:
          convertedDisposition = CREATE_ALWAYS;
          break;
        case FILE_OPEN:
          convertedDisposition = OPEN_EXISTING;
          break;
        case FILE_CREATE:
          convertedDisposition = CREATE_NEW;
          break;
        case FILE_OPEN_IF:
          convertedDisposition = OPEN_ALWAYS;
          break;
        case FILE_OVERWRITE:
          convertedDisposition = TRUNCATE_EXISTING;
          break;
        case FILE_OVERWRITE_IF:
          convertedDisposition = CREATE_ALWAYS;
          break;
        default:
          spdlog::get("hooks")->error("invalid disposition: {0}", CreateDisposition);
          break;
        }

        DWORD convertedAccess = DesiredAccess & (GENERIC_READ | GENERIC_WRITE |
                                                 GENERIC_EXECUTE | GENERIC_ALL);
        if ((DesiredAccess &
             (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL | MAXIMUM_ALLOWED)) != 0 ||
            (DesiredAccess & FILE_GENERIC_READ) == FILE_GENERIC_READ)
          convertedAccess |= GENERIC_READ;
        if ((DesiredAccess &
             (FILE_WRITE_DATA | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED)) != 0 ||
            (DesiredAccess & FILE_GENERIC_WRITE) == FILE_GENERIC_WRITE)
          convertedAccess |= GENERIC_WRITE;
        if ((DesiredAccess &
             (FILE_EXECUTE | GENERIC_EXECUTE | GENERIC_ALL | MAXIMUM_ALLOWED)) != 0 ||
            (DesiredAccess & FILE_GENERIC_EXECUTE) == FILE_GENERIC_EXECUTE)
          convertedAccess |= GENERIC_EXECUTE;
        if ((DesiredAccess & FILE_ALL_ACCESS) == FILE_ALL_ACCESS)
          convertedAccess |= GENERIC_ALL;

        SECURITY_ATTRIBUTES securityAttributes{};
        LPSECURITY_ATTRIBUTES lpSecurityAttributes = nullptr;
        if (ObjectAttributes != nullptr &&
            ObjectAttributes->SecurityDescriptor != nullptr) {
          securityAttributes.nLength = sizeof(securityAttributes);
          securityAttributes.lpSecurityDescriptor =
              ObjectAttributes->SecurityDescriptor;
          securityAttributes.bInheritHandle = FALSE;
          lpSecurityAttributes              = &securityAttributes;
        }

        ULONG originalDisposition = CreateDisposition;
        CreateRerouter rerouter;
        bool proceed = false;
        {
          auto readContext = READ_CONTEXT();
          std::wstring remapped;
          if (maybeRemapVirtualCwd(readContext,
                                   usvfs::core::stripNtPrefix(outResolvedPath.view()),
                                   remapped)) {
            outResolvedPath = usvfs::core::ensureNtPrefix(remapped);
            inPathW         = static_cast<LPCWSTR>(outResolvedPath);
          }

          proceed =
              (CreateDisposition == FILE_OPEN)
                  ? rerouter.rerouteOpenExisting(readContext, callContext, inPathW)
                  : rerouter.rerouteCreate(readContext, callContext, inPathW,
                                           convertedDisposition, convertedAccess,
                                           lpSecurityAttributes);
        }

        if (proceed) {
          switch (convertedDisposition) {
          case CREATE_NEW:
            CreateDisposition = FILE_CREATE;
            break;
          case CREATE_ALWAYS:
            if (CreateDisposition != FILE_SUPERSEDE)
              CreateDisposition = FILE_OVERWRITE_IF;
            break;
          case OPEN_EXISTING:
            CreateDisposition = FILE_OPEN;
            break;
          case OPEN_ALWAYS:
            CreateDisposition = FILE_OPEN_IF;
            break;
          case TRUNCATE_EXISTING:
            CreateDisposition = FILE_OVERWRITE;
            break;
          }

          RedirectionInfo redir = applyReroute(rerouter);
          AdjustedObjectAttributes adjustedAttributes(redir, ObjectAttributes);

          PRE_REALCALL
          res = callOrigNtCreateFile(
              FileHandle, DesiredAccess, adjustedAttributes.get(), IoStatusBlock,
              AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
              CreateOptions, EaBuffer, EaLength);
          POST_REALCALL
          rerouter.updateResult(callContext, res >= 0);

          if (res >= 0) {
            const bool isDir = (CreateOptions & FILE_DIRECTORY_FILE) != 0;
            if (rerouter.newReroute()) {
              rerouter.insertMapping(WRITE_CONTEXT(), isDir);
            }

            if ((isDir || rerouter.isDir()) && rerouter.wasRerouted() &&
                ((CreateOptions &
                  (FILE_OPEN_FOR_BACKUP_INTENT | FILE_DIRECTORY_FILE)) != 0)) {
              auto normStrip = [](std::wstring_view p) noexcept {
                p = usvfs::core::stripNtPrefix(p);
                while (p.size() > 3 && (p.back() == L'\\' || p.back() == L'/')) {
                  p.remove_suffix(1);
                }
                return p;
              };
              const std::wstring_view targetView =
                  rerouter.fileName() != nullptr
                      ? std::wstring_view(rerouter.fileName())
                      : std::wstring_view{};
              const std::wstring_view origStripped  = normStrip(inPathW);
              const std::wstring_view redirStripped = normStrip(targetView);
              const bool isIdentity = origStripped.size() == redirStripped.size() &&
                                      usvfs::core::startsWithIgnoreCase<wchar_t>(
                                          origStripped, redirStripped);
              if (!isIdentity) {
                if (auto* state = HookContext::tryProcessState()) {
                  state->searchHandles().insert(
                      *FileHandle, inPathW,
                      rerouter.fileName() != nullptr ? rerouter.fileName() : L"");
                }
              }
            }
          }

          if (rerouter.wasRerouted() || rerouter.changedError() ||
              originalDisposition != CreateDisposition) {
            LOG_CALL()
                .PARAM(inPathW)
                .PARAM(rerouter.fileName())
                .PARAMHEX(DesiredAccess)
                .PARAMHEX(originalDisposition)
                .PARAMHEX(CreateDisposition)
                .PARAMHEX(FileAttributes)
                .PARAMHEX(res)
                .PARAMHEX(*FileHandle)
                .PARAM(rerouter.originalError())
                .PARAM(rerouter.error());
          }
        } else {
          // GuaranteedFailure: do NOT fall through to the un-rerouted real path.
          const NTSTATUS failStatus = win32ErrorToNtStatus(rerouter.error());
          if (IoStatusBlock != nullptr) {
            IoStatusBlock->Status      = failStatus;
            IoStatusBlock->Information = 0;
          }
          res = failStatus;
        }

        return res;
      });
}

NTSTATUS WINAPI usvfs::hook_NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
                                         POBJECT_ATTRIBUTES ObjectAttributes,
                                         PIO_STATUS_BLOCK IoStatusBlock,
                                         PLARGE_INTEGER AllocationSize,
                                         ULONG FileAttributes, ULONG ShareAccess,
                                         ULONG CreateDisposition, ULONG CreateOptions,
                                         PVOID EaBuffer, ULONG EaLength)
{
  UnicodeString resolvedPath;
  NTSTATUS res = ntdll_mess_NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes,
                                         IoStatusBlock, AllocationSize, FileAttributes,
                                         ShareAccess, CreateDisposition, CreateOptions,
                                         EaBuffer, EaLength, resolvedPath);
  if (res >= 0 && ObjectAttributes && FileHandle &&
      (CreateOptions & FILE_OPEN_BY_FILE_ID) == 0 &&
      !usvfs::g_HooksDisabled.load(std::memory_order_relaxed)) {
    if (auto* state = usvfs::HookContext::tryProcessState()) {
      bool tracked = false;
      if (resolvedPath.size() > 0) {
        if (isTrackableFilePath(resolvedPath.view())) {
          state->handlePaths().insert(*FileHandle, resolvedPath);
          tracked = true;
        }
      } else {
        UnicodeString ntPath =
            CreateUnicodeString(ObjectAttributes, state->handlePaths());
        std::wstring remapped;
        if (maybeRemapVirtualCwd(state, usvfs::core::stripNtPrefix(ntPath.view()),
                                 remapped)) {
          ntPath = usvfs::core::ensureNtPrefix(remapped);
        }
        if (isTrackableFilePath(ntPath.view())) {
          state->handlePaths().insert(*FileHandle, ntPath);
          tracked = true;
        }
      }
      if (tracked) {
        state->handlePaths().markPendingDelete(
            *FileHandle, (CreateOptions & FILE_DELETE_ON_CLOSE) != 0);
      }
    }
  }
  return res;
}

NTSTATUS WINAPI usvfs::hook_NtClose(HANDLE Handle)
{
  if (detail::isHookBypassed<MutExHookGroup::ALL_GROUPS, HookId::NtClose>()) {
    return callOrigNtClose(Handle);
  }
  if (auto* state = HookContext::tryProcessState();
      state != nullptr && !state->isHandleTrackedFast(Handle)) {
    return callOrigNtClose(Handle);
  }

  return executeNtHook<MutExHookGroup::ALL_GROUPS, HookId::NtClose>(
      __MYFUNC__,
      [&]() {
        return callOrigNtClose(Handle);
      },
      [&](HookCallContext& callContext) -> NTSTATUS {
        bool log = false;
        UnicodeString pendingDeleteNtPath;
        if (auto* state = HookContext::tryProcessState()) {
          if (state->handlePaths().hasPendingDeletes() &&
              state->handlePaths().takePendingDelete(Handle)) {
            pendingDeleteNtPath = state->handlePaths().lookup(Handle);
          }
          log = state->onHandleClosed(Handle);
        }

        PRE_REALCALL
        NTSTATUS res = callOrigNtClose(Handle);
        POST_REALCALL

        if (res >= 0 && pendingDeleteNtPath.size() > 0) {
          std::wstring dosPath(usvfs::core::stripNtPrefix(pendingDeleteNtPath.view()));
          if (!dosPath.empty()) {
            bool isDir = false;
            RerouteW reroute;
            {
              auto readCtx = READ_CONTEXT();
              std::wstring remapped;
              if (maybeRemapVirtualCwd(readCtx, dosPath, remapped)) {
                dosPath = std::move(remapped);
              }
              isDir   = lookupVfsIsDirectory(readCtx, dosPath);
              reroute = RerouteW::create(readCtx, callContext, dosPath.c_str());
            }

            // Skip removing the VFS mapping if the backing file still exists
            // (e.g. another open handle kept it alive).
            bool backingStillExists = false;
            {
              const std::wstring_view checkDos =
                  reroute.wasRerouted() ? std::wstring_view(reroute.fileName())
                                        : std::wstring_view(dosPath);
              UnicodeString checkNt = usvfs::core::ensureNtPrefix(checkDos);
              OBJECT_ATTRIBUTES oa{};
              oa.Length     = sizeof(oa);
              oa.ObjectName = static_cast<PUNICODE_STRING>(checkNt);
              oa.Attributes = OBJ_CASE_INSENSITIVE;
              FILE_BASIC_INFORMATION fbi{};
              backingStillExists =
                  (callOrigNtQueryAttributesFile(&oa, &fbi) == STATUS_SUCCESS);
            }

            if (!backingStillExists) {
              reroute.removeMapping(WRITE_CONTEXT(), isDir);
              if (reroute.wasRerouted()) {
                LOG_CALL().PARAM(Handle).PARAM(dosPath).PARAMWRAP(res);
              }
            }
          }
        }

        if (log) {
          LOG_CALL().PARAM(Handle).PARAMWRAP(res);
        }

        return res;
      });
}

NTSTATUS WINAPI usvfs::hook_NtDeleteFile(POBJECT_ATTRIBUTES ObjectAttributes)
{
  return executeNtHook<MutExHookGroup::DELETE_FILE, HookId::NtDeleteFile>(
      __MYFUNC__,
      [&]() {
        return callOrigNtDeleteFile(ObjectAttributes);
      },
      [&](HookCallContext& callContext) -> NTSTATUS {
        if (isUntrackedRootDirectory(ObjectAttributes)) {
          return callOrigNtDeleteFile(ObjectAttributes);
        }
        UnicodeString inPath = CreateUnicodeString(ObjectAttributes);
        RedirectionInfo redir;
        {
          auto readCtx = READ_CONTEXT();
          redir        = applyReroute(readCtx, callContext, inPath);
        }
        AdjustedObjectAttributes adjustedAttributes(redir, ObjectAttributes);

        PRE_REALCALL
        NTSTATUS res = callOrigNtDeleteFile(adjustedAttributes.get());
        POST_REALCALL

        if (res >= 0 && inPath.size() > 0) {
          std::wstring dosPath(usvfs::core::stripNtPrefix(inPath.view()));
          if (!dosPath.empty()) {
            bool isDir = false;
            RerouteW reroute;
            {
              auto readCtx = READ_CONTEXT();
              std::wstring remapped;
              if (maybeRemapVirtualCwd(readCtx, dosPath, remapped)) {
                dosPath = std::move(remapped);
              }
              isDir   = lookupVfsIsDirectory(readCtx, dosPath);
              reroute = RerouteW::create(readCtx, callContext, dosPath.c_str());
            }
            reroute.removeMapping(WRITE_CONTEXT(), isDir);
          }
        }

        if (redir.redirected) {
          LOG_CALL()
              .addParam("source", ObjectAttributes)
              .addParam("rerouted", adjustedAttributes.get())
              .PARAMWRAP(res);
        }

        return res;
      });
}

NTSTATUS WINAPI usvfs::hook_NtQueryAttributesFile(
    POBJECT_ATTRIBUTES ObjectAttributes, PFILE_BASIC_INFORMATION FileInformation)
{
  return executeNtHook<MutExHookGroup::FILE_ATTRIBUTES, HookId::NtQueryAttributesFile>(
      __MYFUNC__,
      [&]() {
        return callOrigNtQueryAttributesFile(ObjectAttributes, FileInformation);
      },
      [&](HookCallContext& callContext) -> NTSTATUS {
        if (isUntrackedRootDirectory(ObjectAttributes)) {
          return callOrigNtQueryAttributesFile(ObjectAttributes, FileInformation);
        }
        UnicodeString inPath  = CreateUnicodeString(ObjectAttributes);
        auto readCtx          = READ_CONTEXT();
        RedirectionInfo redir = applyReroute(readCtx, callContext, inPath);
        AdjustedObjectAttributes adjustedAttributes(redir, ObjectAttributes);

        PRE_REALCALL
        NTSTATUS res =
            callOrigNtQueryAttributesFile(adjustedAttributes.get(), FileInformation);
        POST_REALCALL

        res =
            fixObjectPathNotFound(res, readCtx, callContext, inPath, redir.redirected);

        if (redir.redirected) {
          LOG_CALL()
              .addParam("source", ObjectAttributes)
              .addParam("rerouted", adjustedAttributes.get())
              .PARAMWRAP(res);
        }

        return res;
      });
}

NTSTATUS WINAPI usvfs::hook_NtQueryFullAttributesFile(
    POBJECT_ATTRIBUTES ObjectAttributes, PFILE_NETWORK_OPEN_INFORMATION FileInformation)
{
  return executeNtHook<MutExHookGroup::FILE_ATTRIBUTES,
                       HookId::NtQueryFullAttributesFile>(
      __MYFUNC__,
      [&]() {
        return callOrigNtQueryFullAttributesFile(ObjectAttributes, FileInformation);
      },
      [&](HookCallContext& callContext) -> NTSTATUS {
        if (isUntrackedRootDirectory(ObjectAttributes)) {
          return callOrigNtQueryFullAttributesFile(ObjectAttributes, FileInformation);
        }
        UnicodeString inPath;
        try {
          inPath = CreateUnicodeString(ObjectAttributes);
        } catch (const std::exception&) {
          return callOrigNtQueryFullAttributesFile(ObjectAttributes, FileInformation);
        }

        auto readCtx          = READ_CONTEXT();
        RedirectionInfo redir = applyReroute(readCtx, callContext, inPath);
        AdjustedObjectAttributes adjustedAttributes(redir, ObjectAttributes);

        PRE_REALCALL
        NTSTATUS res = callOrigNtQueryFullAttributesFile(adjustedAttributes.get(),
                                                         FileInformation);
        POST_REALCALL

        res =
            fixObjectPathNotFound(res, readCtx, callContext, inPath, redir.redirected);

        if (redir.redirected) {
          LOG_CALL()
              .addParam("source", ObjectAttributes)
              .addParam("rerouted", adjustedAttributes.get())
              .PARAMWRAP(res);
        }

        return res;
      });
}

NTSTATUS WINAPI usvfs::hook_NtTerminateProcess(HANDLE ProcessHandle,
                                               NTSTATUS ExitStatus)
{
  return executeNtHook<MutExHookGroup::NO_GROUP, HookId::NtTerminateProcess>(
      __MYFUNC__,
      [&]() {
        return callOrigNtTerminateProcess(ProcessHandle, ExitStatus);
      },
      [&](HookCallContext&) -> NTSTATUS {
        const bool isCurrentProcess =
            ProcessHandle == (HANDLE)-1 || ProcessHandle == 0 ||
            GetProcessId(ProcessHandle) == GetCurrentProcessId();

        if (isCurrentProcess) {
          prepareProcessExit();
        }

        return callOrigNtTerminateProcess(ProcessHandle, ExitStatus);
      });
}
