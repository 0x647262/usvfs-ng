#pragma once

#include <algorithm>
#include <string>
#include <string_view>

#include <boost/filesystem.hpp>
#include <loghelpers.h>
#include <vfs_path_policy.h>
#include <vfs_resolver.h>

#include "hookcallcontext.h"
#include "hookcontext.h"
#include "process_hook_state.h"
#include "stringcast.h"

namespace usvfs
{

inline DWORD realGetFileAttributesW(LPCWSTR fileName) noexcept
{
  // Guard with FILE_ATTRIBUTES because GetFileAttributesW is no longer hooked at
  // the Win32 layer and delegates to our hooked NtQueryAttributesFile.
  FunctionGroupLock lock(MutExHookGroup::FILE_ATTRIBUTES);
  return ::GetFileAttributesW(fileName);
}

// returns true iff the path exists (checks only real paths)
static inline bool pathExists(LPCWSTR fileName)
{
  return realGetFileAttributesW(fileName) != INVALID_FILE_ATTRIBUTES;
}

// returns true iff the path exists and is a file (checks only real paths)
static inline bool pathIsFile(LPCWSTR fileName)
{
  const DWORD attrib = realGetFileAttributesW(fileName);
  return attrib != INVALID_FILE_ATTRIBUTES && (attrib & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

// returns true iff the path exists and is a directory (checks only real paths)
static inline bool pathIsDirectory(LPCWSTR fileName)
{
  const DWORD attrib = realGetFileAttributesW(fileName);
  return attrib != INVALID_FILE_ATTRIBUTES && (attrib & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

// returns true iff the path does not exist but its parent directory does (checks only
// real paths)
static inline bool pathDirectlyAvailable(LPCWSTR pathName)
{
  const DWORD attrib = realGetFileAttributesW(pathName);
  return attrib == INVALID_FILE_ATTRIBUTES && ::GetLastError() == ERROR_FILE_NOT_FOUND;
}

// --- usvfs_core concept adapters ---

class TreeRedirectionStoreAdapter
{
public:
  explicit TreeRedirectionStoreAdapter(const RedirectionTreeContainer& table) noexcept
      : m_Table(table)
  {}

  core::StoreLookupResult lookup(std::string_view utf8Path) const
  {
    core::StoreLookupResult result;
    m_Table.withReadLock([&]() {
      result                      = {};
      const RedirectionTree* node = m_Table->findNodeRaw(utf8Path);
      if (node != nullptr && (node->data().hasTarget() || node->isDirectory())) {
        result.found       = true;
        result.isDirectory = node->isDirectory();
        std::string scratch;
        const std::string_view resolved = resolveTargetUtf8(m_Table, *node, scratch);
        if (!resolved.empty()) {
          result.resolvedTargetOverride = core::utf8ToUtf16(resolved);
        } else {
          result.resolvedTargetOverride = core::utf8ToUtf16(utf8Path);
        }
      }
    });
    return result;
  }

  core::CreateTargetResult findDeepestCreateTarget(std::string_view utf8Path) const
  {
    core::CreateTargetResult result;
    m_Table.withReadLock([&]() {
      result = {};
      std::vector<std::string_view> parts;
      size_t deepestDepth           = 0;
      const RedirectionTree* target = nullptr;
      m_Table->visitPathRaw(utf8Path, [&](const RedirectionTree* node) {
        parts.push_back(node->nameView());
        if (node->hasFlag(shared::FLAG_CREATETARGET)) {
          target       = node;
          deepestDepth = parts.size();
        }
      });
      if (target != nullptr) {
        result.found = true;
        std::string baseUtf8;
        for (size_t i = 0; i < deepestDepth; ++i) {
          if (i > 0 && !baseUtf8.empty() && baseUtf8.back() != '\\') {
            baseUtf8.push_back('\\');
          }
          baseUtf8.append(parts[i]);
        }
        result.basePath = core::utf8ToUtf16(baseUtf8);
        std::string scratch;
        const std::string_view resolved = resolveTargetUtf8(m_Table, *target, scratch);
        result.targetPath               = core::utf8ToUtf16(resolved);
      }
    });
    return result;
  }

private:
  const RedirectionTreeContainer& m_Table;
};

class MapTrackerDeleteAdapter
{
public:
  explicit MapTrackerDeleteAdapter(const MapTracker& tracker) noexcept
      : m_Tracker(tracker)
  {}

  std::wstring lookup(const std::wstring& realPath) const
  {
    return m_Tracker.lookup(realPath);
  }

private:
  const MapTracker& m_Tracker;
};

struct OrigHostFileSystemAdapter
{
  unsigned long realFileAttributes(const wchar_t* path,
                                   unsigned long& outLastError) const noexcept
  {
    if (path == nullptr || path[0] == L'\0') {
      outLastError = ERROR_INVALID_PARAMETER;
      return INVALID_FILE_ATTRIBUTES;
    }

    const std::wstring_view view(path);
    std::wstring normalized;
    LPCWSTR queryPath = path;

    if (view.size() >= 4 && view[0] == L'\\' && view[1] == L'?' && view[2] == L'?' &&
        view[3] == L'\\') {
      const std::wstring_view body = view.substr(4);
      normalized.reserve(body.size() + 4);
      normalized.assign(LR"(\\?\)");
      normalized.append(body);
      queryPath = normalized.c_str();
    } else if (view.size() >= MAX_PATH &&
               !(view.size() >= 4 && view[0] == L'\\' && view[1] == L'\\' &&
                 view[2] == L'?' && view[3] == L'\\')) {
      if (view.size() >= 2 && view[0] == L'\\' && view[1] == L'\\') {
        normalized.assign(LR"(\\?\UNC\)");
        normalized.append(view.substr(2));
      } else {
        normalized.assign(LR"(\\?\)");
        normalized.append(view);
      }
      queryPath = normalized.c_str();
    }

    const DWORD attr = realGetFileAttributesW(queryPath);
    outLastError     = ::GetLastError();
    return attr;
  }
};

inline core::CreateDispositionKind win32ToDispositionKind(DWORD disp) noexcept
{
  switch (disp) {
  case CREATE_ALWAYS:
    return core::CreateDispositionKind::CreateAlways;
  case CREATE_NEW:
    return core::CreateDispositionKind::CreateNew;
  case OPEN_ALWAYS:
    return core::CreateDispositionKind::OpenAlways;
  case TRUNCATE_EXISTING:
    return core::CreateDispositionKind::TruncateExisting;
  case OPEN_EXISTING:
  default:
    return core::CreateDispositionKind::OpenExisting;
  }
}

inline DWORD dispositionKindToWin32(core::CreateDispositionKind kind) noexcept
{
  switch (kind) {
  case core::CreateDispositionKind::CreateAlways:
    return CREATE_ALWAYS;
  case core::CreateDispositionKind::CreateNew:
    return CREATE_NEW;
  case core::CreateDispositionKind::OpenAlways:
    return OPEN_ALWAYS;
  case core::CreateDispositionKind::TruncateExisting:
    return TRUNCATE_EXISTING;
  case core::CreateDispositionKind::OpenExisting:
  default:
    return OPEN_EXISTING;
  }
}

class RerouteW
{
  std::wstring m_Buffer{};
  std::wstring m_RealPath{};
  bool m_Rerouted{false};
  LPCWSTR m_FileName{nullptr};
  bool m_PathCreated{false};
  bool m_NewReroute{false};

public:
  RerouteW() = default;

  RerouteW(RerouteW&& reference) noexcept
      : m_Buffer(std::move(reference.m_Buffer)),
        m_RealPath(std::move(reference.m_RealPath)), m_Rerouted(reference.m_Rerouted),
        m_PathCreated(reference.m_PathCreated), m_NewReroute(reference.m_NewReroute)
  {
    m_FileName           = reference.m_FileName != nullptr ? m_Buffer.c_str() : nullptr;
    reference.m_FileName = nullptr;
  }

  RerouteW& operator=(RerouteW&& reference) noexcept
  {
    if (this != &reference) {
      m_Buffer      = std::move(reference.m_Buffer);
      m_RealPath    = std::move(reference.m_RealPath);
      m_Rerouted    = reference.m_Rerouted;
      m_PathCreated = reference.m_PathCreated;
      m_NewReroute  = reference.m_NewReroute;
      m_FileName    = reference.m_FileName != nullptr ? m_Buffer.c_str() : nullptr;
      reference.m_FileName = nullptr;
    }
    return *this;
  }

  RerouteW(const RerouteW& reference)  = delete;
  RerouteW& operator=(const RerouteW&) = delete;

  LPCWSTR fileName() const noexcept { return m_FileName; }

  const std::wstring& buffer() const noexcept { return m_Buffer; }

  bool wasRerouted() const noexcept { return m_Rerouted; }

  bool newReroute() const noexcept { return m_NewReroute; }

  void resetPassthrough() noexcept
  {
    m_Buffer.clear();
    m_RealPath.clear();
    m_Rerouted    = false;
    m_FileName    = nullptr;
    m_PathCreated = false;
    m_NewReroute  = false;
  }

  void insertMapping(const HookContext::Ptr& context, bool directory = false)
  {
    if (directory) {
      addDirectoryMapping(context, m_RealPath, m_FileName);

      // In case we have just created a "fake" directory, it is no longer fake and need
      // to remove it and all its parent folders from the fake map:
      auto& fakeDirTracker = context->processState().fakeDirTracker();
      std::wstring dir     = m_FileName;
      while (fakeDirTracker.erase(dir)) {
        dir = fs::path(dir).parent_path().wstring();
      }
    } else {
      spdlog::get("hooks")->info(
          "mapping file in vfs: {}, {}",
          shared::string_cast<std::string>(m_RealPath, shared::CodePage::UTF8),
          shared::string_cast<std::string>(m_FileName, shared::CodePage::UTF8));
      context->redirectionTable().addFile(
          m_RealPath, RedirectionDataLocal(shared::string_cast<std::string>(
                          m_FileName, shared::CodePage::UTF8)));

      context->processState().deleteTracker().erase(m_RealPath);
    }
  }

  void removeMapping(const HookContext::Ptr& writeContext, bool directory = false)
  {
    bool addToDelete     = false;
    bool dontAddToDelete = false;

    bool found = wasRerouted();
    if (!found) {
      TreeRedirectionStoreAdapter store(writeContext->redirectionTable());
      core::Utf8PathBuffer utf8Buf;
      const auto ct = store.findDeepestCreateTarget(utf8Buf.assign(m_RealPath));
      if (ct.found) {
        found = true;
      }
    }
    if (found) {
      addToDelete = true;
    }

    if (wasRerouted()) {
      // Re-resolve the node under the write lock instead of caching a NodePtrT
      // across READ_CONTEXT -> WRITE_CONTEXT (which could unmap if SHM grew).
      bool removed = false;
      {
        core::Utf8PathBuffer utf8Buf;
        const std::string_view realPathU8 = utf8Buf.assign(m_RealPath);
        auto writeLock = writeContext->redirectionTable().writeLock();
        auto node      = writeContext->redirectionTable()->findNode(realPathU8);
        if (node.get() != nullptr) {
          node->removeFromTree();
          removed = true;
        }
      }
      if (!removed) {
        spdlog::get("usvfs")->warn("Node not removed: {}",
                                   shared::string_cast<std::string>(m_FileName));
      }

      if (!directory) {
        auto& fakeDirTracker = writeContext->processState().fakeDirTracker();
        std::wstring parent  = m_FileName;
        while (true) {
          parent = fs::path(parent).parent_path().wstring();
          if (fakeDirTracker.contains(parent)) {
            dontAddToDelete = true;
            BOOL removedDir = FALSE;
            DWORD error     = ERROR_SUCCESS;
            {
              FunctionGroupLock lock(MutExHookGroup::ALL_GROUPS);
              removedDir = ::RemoveDirectoryW(parent.c_str());
              error      = ::GetLastError();
            }
            if (removedDir) {
              fakeDirTracker.erase(parent);
              spdlog::get("usvfs")->info("removed empty fake directory: {}",
                                         shared::string_cast<std::string>(parent));
            } else if (error != ERROR_DIR_NOT_EMPTY) {
              spdlog::get("usvfs")->warn("removing fake directory failed: {}, error={}",
                                         shared::string_cast<std::string>(parent),
                                         error);
              break;
            }
          } else {
            break;
          }
        }
      }
    }
    if (addToDelete && !dontAddToDelete) {
      writeContext->processState().deleteTracker().insert(m_RealPath, m_FileName);
    }
  }

  static bool createFakePath(fs::path path, LPSECURITY_ATTRIBUTES securityAttributes,
                             MapTracker& fakeDirTracker)
  {
    if (!path.has_relative_path()) {
      throw shared::windows_error(
          "createFakePath() refusing to create non-existing top level path: " +
          path.string());
    }

    DWORD attr = realGetFileAttributesW(path.c_str());
    DWORD err  = ::GetLastError();
    if (attr != INVALID_FILE_ATTRIBUTES) {
      if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        return false;
      }
      throw shared::windows_error("createFakePath() called on a file: " +
                                  path.string());
    }
    if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
      throw shared::windows_error(
          "createFakePath() GetFileAttributesW failed on: " + path.string(), err);
    }

    if (err != ERROR_FILE_NOT_FOUND) {
      createFakePath(path.parent_path(), securityAttributes, fakeDirTracker);
    }

    BOOL res = ::CreateDirectoryW(path.c_str(), securityAttributes);
    if (res) {
      fakeDirTracker.insert(path.wstring(), std::wstring());
    } else {
      err = ::GetLastError();
      throw shared::windows_error(
          "createFakePath() CreateDirectoryW failed on: " + path.string(), err);
    }
    return true;
  }

  static bool addDirectoryMapping(const HookContext::Ptr& context,
                                  const fs::path& originalPath,
                                  const fs::path& reroutedPath)
  {
    if (originalPath.empty() || reroutedPath.empty()) {
      spdlog::get("hooks")->error("RerouteW::addDirectoryMapping failed: {}, {}",
                                  shared::string_cast<std::string>(
                                      originalPath.wstring(), shared::CodePage::UTF8)
                                      .c_str(),
                                  shared::string_cast<std::string>(
                                      reroutedPath.wstring(), shared::CodePage::UTF8)
                                      .c_str());
      return false;
    }

    auto lookupParent =
        context->redirectionTable()->findNode(originalPath.parent_path());
    if (!lookupParent.get() || !lookupParent->data().hasTarget()) {
      if (!addDirectoryMapping(context, originalPath.parent_path(),
                               reroutedPath.parent_path())) {
        spdlog::get("hooks")->error("RerouteW::addDirectoryMapping failed: {}, {}",
                                    shared::string_cast<std::string>(
                                        originalPath.wstring(), shared::CodePage::UTF8)
                                        .c_str(),
                                    shared::string_cast<std::string>(
                                        reroutedPath.wstring(), shared::CodePage::UTF8)
                                        .c_str());
        return false;
      }
    }

    std::string reroutedU8 = shared::string_cast<std::string>(reroutedPath.wstring(),
                                                              shared::CodePage::UTF8);
    if (reroutedU8.empty() || reroutedU8[reroutedU8.size() - 1] != '\\') {
      reroutedU8 += "\\";
    }

    spdlog::get("hooks")->info("mapping directory in vfs: {}, {}",
                               shared::string_cast<std::string>(originalPath.wstring(),
                                                                shared::CodePage::UTF8),
                               reroutedU8.c_str());

    context->redirectionTable().addDirectory(
        originalPath, RedirectionDataLocal(reroutedU8),
        shared::FLAG_DIRECTORY | shared::FLAG_CREATETARGET);

    fs::directory_iterator end_itr;
    for (fs::directory_iterator itr(reroutedPath); itr != end_itr; ++itr) {
      if (is_regular_file(itr->path())) {
        std::string fileReroutedU8 = shared::string_cast<std::string>(
            itr->path().wstring(), shared::CodePage::UTF8);
        spdlog::get("hooks")->info(
            "mapping file in vfs: {}, {}",
            shared::string_cast<std::string>(
                (originalPath / itr->path().filename()).wstring(),
                shared::CodePage::UTF8),
            fileReroutedU8.c_str());
        context->redirectionTable().addFile(
            fs::path(originalPath / itr->path().filename()),
            RedirectionDataLocal(fileReroutedU8));
      } else {
        addDirectoryMapping(context, originalPath / itr->path().filename(),
                            reroutedPath / itr->path().filename());
      }
    }

    return true;
  }

  static bool interestingPath(const char* inPath) noexcept
  {
    return core::interestingPath(inPath);
  }
  static bool interestingPath(const wchar_t* inPath) noexcept
  {
    return core::interestingPath(inPath);
  }

  static std::wstring absolutePathStr(const wchar_t* inPath)
  {
    if (inPath == nullptr || inPath[0] == L'\0') {
      return {};
    }
    if (core::hasNtPrefix(inPath)) {
      const std::wstring_view body(inPath + 4);
      if (body.size() >= 4 && core::startsWithIgnoreCase<wchar_t>(body, LR"(UNC\)")) {
        std::wstring unc;
        unc.reserve(body.size() - 2);
        unc.assign(LR"(\\)");
        unc.append(body.substr(4));
        return unc;
      }
      return std::wstring(body);
    } else if ((shared::startswith(inPath, LR"(\\localhost\)") ||
                shared::startswith(inPath, LR"(\\127.0.0.1\)")) &&
               inPath[12] != L'\0' && inPath[13] == L'$') {
      std::wstring newPath;
      newPath += towupper(inPath[12]);
      newPath += L':';
      newPath += &inPath[14];
      return newPath;
    } else if (inPath[0] == L'\0') {
      return {};
    } else if (inPath[1] == L':' && (inPath[2] == L'\\' || inPath[2] == L'/')) {
      return std::wstring(inPath);
    } else if (inPath[1] == L':' || inPath[0] == L'\\' || inPath[0] == L'/') {
      // Drive-relative (e.g. "C:Data\foo.esp") or root-relative ("\Data\foo.esp").
      return winapi::wide::getFullPathName(inPath).first;
    }

    WCHAR stackCwd[MAX_PATH];
    const DWORD cwdLen = ::GetCurrentDirectoryW(MAX_PATH, stackCwd);
    if (cwdLen == 0) {
      return std::wstring(inPath);
    }

    std::wstring joined;
    if (cwdLen < MAX_PATH) {
      joined.assign(stackCwd, cwdLen);
    } else {
      std::wstring heapCwd(static_cast<size_t>(cwdLen) + 1, L'\0');
      const DWORD copied = ::GetCurrentDirectoryW(cwdLen + 1, heapCwd.data());
      if (copied == 0 || copied > cwdLen) {
        return std::wstring(inPath);
      }
      heapCwd.resize(copied);
      joined = std::move(heapCwd);
    }

    if (!joined.empty() && joined.back() != L'\\' && joined.back() != L'/') {
      joined.push_back(L'\\');
    }
    joined.append(inPath);
    return joined;
  }

  static fs::path absolutePath(const wchar_t* inPath)
  {
    return fs::path(absolutePathStr(inPath));
  }

  static std::wstring canonizePath(std::wstring_view inPath)
  {
    return core::canonicalizeLexical(inPath);
  }

  static fs::path canonizePath(const fs::path& inPath)
  {
    return fs::path(core::canonicalizeLexical(inPath.native()));
  }

  static RerouteW fromDecision(core::RerouteDecision decision,
                               bool pathCreated = false) noexcept
  {
    RerouteW result;
    result.m_RealPath    = std::move(decision.realPath);
    result.m_Buffer      = std::move(decision.targetPath);
    result.m_Rerouted    = decision.wasRerouted;
    result.m_NewReroute  = decision.newReroute;
    result.m_PathCreated = pathCreated;
    result.m_FileName    = result.m_Buffer.empty() ? nullptr : result.m_Buffer.c_str();
    return result;
  }

  static RerouteW createCanonical(const HookContext::ConstPtr& context,
                                  const HookCallContext& callContext,
                                  std::wstring_view originalInput,
                                  std::wstring_view canonicalPath, bool inverse = false)
  {
    RerouteW result;

    if (core::interestingPath(originalInput) && callContext.active()) {
      const RedirectionTreeContainer& table =
          inverse ? context->inverseTable() : context->redirectionTable();
      TreeRedirectionStoreAdapter store(table);
      MapTrackerDeleteAdapter deletes(context->processState().deleteTracker());
      core::VfsResolver resolver(store, deletes);
      auto decision = resolver.resolveExisting(originalInput, canonicalPath);
      if (decision.newReroute) {
        spdlog::get("hooks")->info(
            "Rerouting file open to location of deleted file: {}",
            shared::string_cast<std::string>(decision.targetPath));
      }
      return fromDecision(std::move(decision));
    }

    if (!originalInput.empty()) {
      result.m_Buffer.assign(originalInput);
      result.m_FileName = result.m_Buffer.c_str();
    }
    return result;
  }

  static RerouteW create(const HookContext::ConstPtr& context,
                         const HookCallContext& callContext, const wchar_t* inPath,
                         bool inverse = false)
  {
    if (interestingPath(inPath) && callContext.active()) {
      const bool verbatim = core::hasNtPrefix(inPath);
      const std::wstring canonical =
          core::canonicalizeLexical(absolutePathStr(inPath), verbatim);
      return createCanonical(context, callContext, inPath, canonical, inverse);
    }

    RerouteW result;
    if (inPath) {
      result.m_Buffer   = inPath;
      result.m_FileName = result.m_Buffer.c_str();
    }
    return result;
  }

  static RerouteW createNew(const HookContext::ConstPtr& context,
                            const HookCallContext& callContext, LPCWSTR inPath,
                            bool createPath                          = true,
                            LPSECURITY_ATTRIBUTES securityAttributes = nullptr)
  {
    RerouteW result;

    if (interestingPath(inPath) && callContext.active()) {
      const bool verbatim = core::hasNtPrefix(inPath);
      const std::wstring canonical =
          core::canonicalizeLexical(absolutePathStr(inPath), verbatim);
      TreeRedirectionStoreAdapter store(context->redirectionTable());
      MapTrackerDeleteAdapter deletes(context->processState().deleteTracker());
      core::VfsResolver resolver(store, deletes);
      auto decision = resolver.resolveCreateNew(inPath, canonical);

      bool pathCreated = false;
      if (decision.wasRerouted && createPath) {
        try {
          FunctionGroupLock lock(MutExHookGroup::ALL_GROUPS);
          pathCreated = createFakePath(fs::path(decision.targetPath).parent_path(),
                                       securityAttributes,
                                       context->processState().fakeDirTracker());
        } catch (const std::exception& e) {
          spdlog::get("hooks")->error(
              "failed to create {}: {}",
              shared::string_cast<std::string>(decision.targetPath), e.what());
        }
      }
      return fromDecision(std::move(decision), pathCreated);
    }

    if (inPath) {
      result.m_Buffer   = inPath;
      result.m_FileName = result.m_Buffer.c_str();
    }
    return result;
  }

  static RerouteW createOrNew(const HookContext::ConstPtr& context,
                              const HookCallContext& callContext, LPCWSTR inPath,
                              bool createPath                          = true,
                              LPSECURITY_ATTRIBUTES securityAttributes = nullptr)
  {
    {
      auto res = create(context, callContext, inPath);
      if (res.wasRerouted() || !interestingPath(inPath) || !callContext.active() ||
          pathExists(inPath)) {
        return std::move(res);
      }
    }
    return createNew(context, callContext, inPath, createPath, securityAttributes);
  }

  static RerouteW noReroute(LPCWSTR inPath)
  {
    RerouteW result;
    if (inPath) {
      result.m_Buffer = inPath;
      core::normalizeSeparators(result.m_Buffer);
      result.m_FileName = result.m_Buffer.c_str();
    }
    return result;
  }
};

class CreateRerouter
{
public:
  // FILE_OPEN / OPEN_EXISTING fast path: skips host GetFileAttributesW,
  // create-target traversal, and heap allocations on VFS misses.
  bool rerouteOpenExisting(const HookContext::ConstPtr& context,
                           const HookCallContext& callContext, LPCWSTR lpFileName)
  {
    if (!RerouteW::interestingPath(lpFileName) || !callContext.active()) {
      m_isDir = false;
      m_error = ERROR_SUCCESS;
      m_reroute.resetPassthrough();
      return true;
    }

    const std::wstring_view inputView(lpFileName);
    const bool verbatim = core::hasNtPrefix(inputView);
    std::wstring absOwned;
    std::wstring_view dosView;
    if (verbatim) {
      dosView = core::stripNtPrefix(inputView);
    } else {
      absOwned = RerouteW::absolutePathStr(lpFileName);
      dosView  = absOwned;
    }

    std::wstring canonOwned;
    std::wstring_view canonicalView = dosView;
    if (core::needsLexicalCanonicalize(dosView, verbatim)) {
      canonOwned    = core::canonicalizeLexical(dosView, verbatim);
      canonicalView = canonOwned;
    }

    // Fast miss path: check deleteTracker + redirectionTable with zero
    // RerouteDecision / m_Buffer heap allocation when not virtualized.
    std::wstring deletedTarget =
        context->processState().deleteTracker().lookup(canonicalView);
    if (deletedTarget.empty()) {
      TreeRedirectionStoreAdapter store(context->redirectionTable());
      core::Utf8PathBuffer utf8Buf;
      const auto hit = store.lookup(utf8Buf.assign(canonicalView));
      if (!hit.found || (hit.linkTargetUtf8.empty() &&
                         hit.resolvedTargetOverride.empty() && !hit.isDirectory)) {
        m_isDir = false;
        m_error = ERROR_SUCCESS;
        m_reroute.resetPassthrough();
        return true;
      }
      // Hit: build decision cleanly without double lookup.
      core::RerouteDecision decision;
      decision.action = core::RerouteAction::Rerouted;
      decision.realPath.assign(canonicalView);
      if (!hit.resolvedTargetOverride.empty()) {
        decision.targetPath = hit.resolvedTargetOverride;
      } else if (!hit.linkTargetUtf8.empty()) {
        decision.targetPath = core::utf8ToUtf16(hit.linkTargetUtf8);
      } else {
        decision.targetPath = core::utf8ToUtf16(hit.virtualPathUtf8);
      }
      core::trimTrailingSlashIfNeeded(inputView, decision.targetPath);
      core::normalizeSeparators(decision.targetPath);
      decision.wasRerouted = true;
      decision.isDirectory = hit.isDirectory;

      m_isDir   = decision.isDirectory;
      m_error   = decision.errorOverride;
      m_reroute = RerouteW::fromDecision(std::move(decision));
      return true;
    }

    core::trimTrailingSlashIfNeeded(inputView, deletedTarget);
    core::normalizeSeparators(deletedTarget);
    core::RerouteDecision decision;
    decision.action = core::RerouteAction::Rerouted;
    decision.realPath.assign(canonicalView);
    decision.targetPath  = std::move(deletedTarget);
    decision.wasRerouted = true;
    decision.newReroute  = true;

    m_isDir   = false;
    m_error   = ERROR_SUCCESS;
    m_reroute = RerouteW::fromDecision(std::move(decision));
    return true;
  }

  bool rerouteCreate(const HookContext::ConstPtr& context,
                     const HookCallContext& callContext, LPCWSTR lpFileName,
                     DWORD& dwCreationDisposition, DWORD dwDesiredAccess,
                     LPSECURITY_ATTRIBUTES lpSecurityAttributes)
  {
    if (!RerouteW::interestingPath(lpFileName) || !callContext.active()) {
      m_isDir   = false;
      m_error   = ERROR_SUCCESS;
      m_reroute = RerouteW::noReroute(lpFileName);
      return true;
    }

    if (dwCreationDisposition == OPEN_EXISTING) {
      return rerouteOpenExisting(context, callContext, lpFileName);
    }

    const bool verbatim       = core::hasNtPrefix(lpFileName);
    const std::wstring absDos = RerouteW::absolutePathStr(lpFileName);
    std::wstring canonOwned;
    std::wstring_view canonicalView = absDos;
    if (core::needsLexicalCanonicalize(absDos, verbatim)) {
      canonOwned    = core::canonicalizeLexical(absDos, verbatim);
      canonicalView = canonOwned;
    }

    TreeRedirectionStoreAdapter store(context->redirectionTable());
    MapTrackerDeleteAdapter deletes(context->processState().deleteTracker());
    OrigHostFileSystemAdapter hostFs;

    // Query existing virtual/real attributes on a DOS path (never \??\ via Win32
    // GetFileAttributesW) using realGetFileAttributesW to avoid hook re-entry.
    core::VfsResolver resolver(store, deletes);
    const auto existing = resolver.resolveExisting(lpFileName, canonicalView);
    DWORD virtAttr      = INVALID_FILE_ATTRIBUTES;
    if (existing.wasRerouted) {
      virtAttr = realGetFileAttributesW(existing.targetPath.c_str());
    } else {
      const std::wstring canonDos(canonicalView);
      virtAttr = realGetFileAttributesW(canonDos.c_str());
    }

    core::CreateDispositionPlanner planner(store, deletes, hostFs);

    auto decision = planner.planCreate(lpFileName, canonicalView,
                                       win32ToDispositionKind(dwCreationDisposition),
                                       dwDesiredAccess, virtAttr);

    m_isDir               = decision.isDirectory;
    m_error               = decision.errorOverride;
    m_directlyAvailable   = decision.directlyAvailable;
    dwCreationDisposition = dispositionKindToWin32(decision.effectiveDisposition);

    if (decision.action == core::RerouteAction::GuaranteedFailure) {
      return false;
    }

    bool pathCreated = false;
    if (decision.newReroute && decision.wasRerouted) {
      try {
        FunctionGroupLock lock(MutExHookGroup::ALL_GROUPS);
        pathCreated = RerouteW::createFakePath(
            fs::path(decision.targetPath).parent_path(), lpSecurityAttributes,
            context->processState().fakeDirTracker());
      } catch (const std::exception& e) {
        spdlog::get("hooks")->error(
            "failed to create {}: {}",
            shared::string_cast<std::string>(decision.targetPath), e.what());
      }
    }

    m_reroute = RerouteW::fromDecision(std::move(decision), pathCreated);
    return true;
  }

  bool rerouteNew(const HookContext::ConstPtr& context, HookCallContext& callContext,
                  LPCWSTR lpFileName, bool replaceExisting, const char* hookName)
  {
    DWORD disposition = replaceExisting ? CREATE_ALWAYS : CREATE_NEW;
    if (!rerouteCreate(context, callContext, lpFileName, disposition, GENERIC_WRITE,
                       nullptr)) {
      spdlog::get("hooks")->info(
          "{} guaranteed failure, skipping original call: {}, replaceExisting={}, "
          "error={}",
          hookName,
          shared::string_cast<std::string>(lpFileName, shared::CodePage::UTF8),
          replaceExisting ? "true" : "false", error());

      callContext.updateLastError(error());
      return false;
    }
    return true;
  }

  void updateResult(HookCallContext& callContext, bool success)
  {
    m_originalError = callContext.lastError();
    if (success) {
      if (m_error == ERROR_SUCCESS) {
        m_error = m_originalError;
      }
    } else if (m_originalError == ERROR_PATH_NOT_FOUND && m_directlyAvailable) {
      m_error = ERROR_FILE_NOT_FOUND;
    } else {
      m_error = m_originalError;
    }
    if (m_error != m_originalError) {
      callContext.updateLastError(m_error);
    }
  }

  DWORD error() const noexcept { return m_error; }
  DWORD originalError() const noexcept { return m_originalError; }
  bool changedError() const noexcept { return m_error != m_originalError; }

  bool isDir() const noexcept { return m_isDir; }
  bool newReroute() const noexcept { return m_reroute.newReroute(); }
  bool wasRerouted() const noexcept { return m_reroute.wasRerouted(); }
  LPCWSTR fileName() const noexcept { return m_reroute.fileName(); }

  void insertMapping(const HookContext::Ptr& context, bool directory = false)
  {
    m_reroute.insertMapping(context, directory);
  }

private:
  DWORD m_error            = ERROR_SUCCESS;
  DWORD m_originalError    = ERROR_SUCCESS;
  bool m_directlyAvailable = false;
  bool m_isDir             = false;
  RerouteW m_reroute;
};

}  // namespace usvfs
