#pragma once

#include <concepts>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "vfs_path_policy.h"

namespace usvfs::core
{

// Pure Win32 ABI constants so usvfs_core has zero <Windows.h> dependency.
inline constexpr unsigned long kInvalidFileAttributes  = 0xFFFFFFFFul;
inline constexpr unsigned long kFileAttributeDirectory = 0x00000010ul;
inline constexpr unsigned long kGenericWrite           = 0x40000000ul;
inline constexpr unsigned long kErrorSuccess           = 0ul;
inline constexpr unsigned long kErrorFileNotFound      = 2ul;
inline constexpr unsigned long kErrorAlreadyExists     = 183ul;
inline constexpr unsigned long kErrorFileExists        = 80ul;
inline constexpr unsigned long kErrorInvalidParameter  = 87ul;

struct StoreLookupResult
{
  bool found{false};
  bool isDirectory{false};
  std::string_view linkTargetUtf8;
  std::wstring resolvedTargetOverride;  // optional when caller already holds UTF-16
  std::string virtualPathUtf8;          // populated for directory-without-target nodes
};

struct CreateTargetResult
{
  bool found{false};
  std::wstring basePath;
  std::wstring targetPath;
};

template <typename T>
concept RedirectionStoreConcept = requires(const T& store, std::string_view utf8Path) {
  { store.lookup(utf8Path) } -> std::convertible_to<StoreLookupResult>;
  {
    store.findDeepestCreateTarget(utf8Path)
  } -> std::convertible_to<CreateTargetResult>;
};

template <typename T>
concept DeleteStateConcept = requires(const T& deletes, const std::wstring& realPath) {
  { deletes.lookup(realPath) } -> std::convertible_to<std::wstring>;
};

template <typename T>
concept HostFileSystemConcept =
    requires(const T& fs, const wchar_t* path, unsigned long& outLastError) {
      {
        fs.realFileAttributes(path, outLastError)
      } -> std::convertible_to<unsigned long>;
    };

enum class CreateDispositionKind : uint8_t
{
  OpenExisting,
  CreateAlways,
  CreateNew,
  OpenAlways,
  TruncateExisting,
};

enum class RerouteAction : uint8_t
{
  Passthrough,
  Rerouted,
  GuaranteedFailure,
};

struct RerouteDecision
{
  RerouteAction action{RerouteAction::Passthrough};
  std::wstring realPath;
  std::wstring targetPath;
  bool wasRerouted{false};
  bool newReroute{false};
  bool isDirectory{false};
  bool directlyAvailable{false};
  unsigned long errorOverride{kErrorSuccess};
  CreateDispositionKind effectiveDisposition{CreateDispositionKind::OpenExisting};
};

// Concept-templated VFS path resolver (header-only, zero virtual dispatch).
template <RedirectionStoreConcept Store, DeleteStateConcept DeleteState>
class VfsResolver
{
public:
  VfsResolver(const Store& store, const DeleteState& deleteState) noexcept
      : m_Store(store), m_DeleteState(deleteState)
  {}

  RerouteDecision resolveExisting(std::wstring_view originalInput,
                                  std::wstring_view canonicalPath) const
  {
    RerouteDecision decision;
    decision.realPath.assign(canonicalPath);

    std::wstring deletedTarget = m_DeleteState.lookup(decision.realPath);
    if (!deletedTarget.empty()) {
      trimTrailingSlashIfNeeded(originalInput, deletedTarget);
      normalizeSeparators(deletedTarget);
      decision.action      = RerouteAction::Rerouted;
      decision.targetPath  = std::move(deletedTarget);
      decision.wasRerouted = true;
      decision.newReroute  = true;
      return decision;
    }

    Utf8PathBuffer utf8Buf;
    const std::string_view utf8 = utf8Buf.assign(canonicalPath);
    const StoreLookupResult hit = m_Store.lookup(utf8);

    if (hit.found && (!hit.linkTargetUtf8.empty() ||
                      !hit.resolvedTargetOverride.empty() || hit.isDirectory)) {
      std::wstring target;
      if (!hit.resolvedTargetOverride.empty()) {
        target = hit.resolvedTargetOverride;
      } else if (!hit.linkTargetUtf8.empty()) {
        target = utf8ToUtf16(hit.linkTargetUtf8);
      } else {
        target = utf8ToUtf16(hit.virtualPathUtf8);
      }
      trimTrailingSlashIfNeeded(originalInput, target);
      normalizeSeparators(target);

      decision.action      = RerouteAction::Rerouted;
      decision.targetPath  = std::move(target);
      decision.wasRerouted = true;
      decision.isDirectory = hit.isDirectory;
      return decision;
    }

    decision.action = RerouteAction::Passthrough;
    decision.targetPath.assign(originalInput);
    return decision;
  }

  RerouteDecision resolveCreateNew(std::wstring_view originalInput,
                                   std::wstring_view canonicalPath) const
  {
    RerouteDecision decision;
    decision.realPath.assign(canonicalPath);

    std::wstring deletedTarget = m_DeleteState.lookup(decision.realPath);
    if (!deletedTarget.empty()) {
      trimTrailingSlashIfNeeded(originalInput, deletedTarget);
      normalizeSeparators(deletedTarget);
      decision.action      = RerouteAction::Rerouted;
      decision.targetPath  = std::move(deletedTarget);
      decision.wasRerouted = true;
      decision.newReroute  = true;
      return decision;
    }

    Utf8PathBuffer utf8Buf;
    const std::string_view utf8  = utf8Buf.assign(canonicalPath);
    const CreateTargetResult hit = m_Store.findDeepestCreateTarget(utf8);
    if (hit.found) {
      std::wstring target =
          joinRelativeTarget(hit.basePath, hit.targetPath, canonicalPath);
      trimTrailingSlashIfNeeded(originalInput, target);
      normalizeSeparators(target);

      decision.action      = RerouteAction::Rerouted;
      decision.targetPath  = std::move(target);
      decision.wasRerouted = true;
      decision.newReroute  = true;
      return decision;
    }

    decision.action = RerouteAction::Passthrough;
    decision.targetPath.assign(originalInput);
    return decision;
  }

private:
  const Store& m_Store;
  const DeleteState& m_DeleteState;
};

// Plans create/open rerouting decisions without invoking hooked APIs.
// HostFS::realFileAttributes MUST bypass FILE_ATTRIBUTES hooks (e.g.
// FunctionGroupLock).
template <RedirectionStoreConcept Store, DeleteStateConcept DeleteState,
          HostFileSystemConcept HostFS>
class CreateDispositionPlanner
{
public:
  CreateDispositionPlanner(const Store& store, const DeleteState& deleteState,
                           const HostFS& hostFs) noexcept
      : m_Resolver(store, deleteState), m_HostFs(hostFs)
  {}

  // FILE_OPEN / OPEN_EXISTING fast path:
  // Skips host GetFileAttributesW and deepest create-target traversal completely.
  RerouteDecision planOpenExisting(std::wstring_view originalInput,
                                   std::wstring_view canonicalPath) const
  {
    RerouteDecision decision = m_Resolver.resolveExisting(originalInput, canonicalPath);
    decision.effectiveDisposition = CreateDispositionKind::OpenExisting;
    return decision;
  }

  RerouteDecision planCreate(std::wstring_view originalInput,
                             std::wstring_view canonicalPath,
                             CreateDispositionKind disposition,
                             unsigned long desiredAccess,
                             unsigned long virtualAttributes) const
  {
    if (disposition == CreateDispositionKind::OpenExisting) {
      return planOpenExisting(originalInput, canonicalPath);
    }

    enum class OpenIntent : uint8_t
    {
      Existing,
      Create,
      Empty,
    };

    OpenIntent intent = OpenIntent::Existing;
    const bool isFile = virtualAttributes != kInvalidFileAttributes &&
                        (virtualAttributes & kFileAttributeDirectory) == 0;
    const bool isDir  = virtualAttributes != kInvalidFileAttributes &&
                        (virtualAttributes & kFileAttributeDirectory) != 0;

    unsigned long errorOverride = kErrorSuccess;
    switch (disposition) {
    case CreateDispositionKind::CreateAlways:
      intent = OpenIntent::Create;
      if (isFile || isDir) {
        errorOverride = kErrorAlreadyExists;
      }
      break;

    case CreateDispositionKind::CreateNew:
      if (isFile || isDir) {
        RerouteDecision fail;
        fail.action = RerouteAction::GuaranteedFailure;
        fail.realPath.assign(canonicalPath);
        fail.targetPath.assign(originalInput);
        fail.isDirectory          = isDir;
        fail.errorOverride        = kErrorFileExists;
        fail.effectiveDisposition = disposition;
        return fail;
      }
      intent = OpenIntent::Create;
      break;

    case CreateDispositionKind::OpenAlways:
      if (isFile || isDir) {
        errorOverride = kErrorAlreadyExists;
      } else {
        intent = OpenIntent::Create;
      }
      break;

    case CreateDispositionKind::TruncateExisting:
      if ((desiredAccess & kGenericWrite) == 0) {
        RerouteDecision fail;
        fail.action = RerouteAction::GuaranteedFailure;
        fail.realPath.assign(canonicalPath);
        fail.targetPath.assign(originalInput);
        fail.isDirectory          = isDir;
        fail.errorOverride        = kErrorInvalidParameter;
        fail.effectiveDisposition = disposition;
        return fail;
      }
      if (isFile || isDir) {
        intent = OpenIntent::Empty;
      }
      break;

    case CreateDispositionKind::OpenExisting:
      break;
    }

    auto realIsDir = [&](const std::wstring& path) {
      unsigned long err        = kErrorSuccess;
      const unsigned long attr = m_HostFs.realFileAttributes(path.c_str(), err);
      return attr != kInvalidFileAttributes && (attr & kFileAttributeDirectory) != 0;
    };

    auto realDirectlyAvailable = [&](const std::wstring& path) {
      unsigned long err        = kErrorSuccess;
      const unsigned long attr = m_HostFs.realFileAttributes(path.c_str(), err);
      return attr == kInvalidFileAttributes && err == kErrorFileNotFound;
    };

    RerouteDecision decision;
    if (isDir && realIsDir(std::wstring(canonicalPath))) {
      decision.action = RerouteAction::Passthrough;
      decision.realPath.assign(canonicalPath);
      decision.targetPath.assign(originalInput);
      normalizeSeparators(decision.targetPath);
    } else {
      decision = m_Resolver.resolveExisting(originalInput, canonicalPath);
    }

    if (decision.wasRerouted && intent == OpenIntent::Create &&
        realIsDir(decision.targetPath)) {
      decision = m_Resolver.resolveCreateNew(originalInput, canonicalPath);
    }

    CreateDispositionKind effective = disposition;
    if (!isDir && !isFile && !decision.wasRerouted &&
        (intent == OpenIntent::Create || intent == OpenIntent::Empty)) {
      decision = m_Resolver.resolveCreateNew(originalInput, canonicalPath);

      const bool newFile =
          !decision.wasRerouted && realDirectlyAvailable(decision.targetPath);
      if (newFile && intent == OpenIntent::Empty) {
        // TRUNCATE_EXISTING fails on a file that does not exist yet.
        effective = CreateDispositionKind::CreateAlways;
      }
      decision.directlyAvailable = newFile;
    }

    decision.isDirectory          = isDir;
    decision.errorOverride        = errorOverride;
    decision.effectiveDisposition = effective;
    return decision;
  }

private:
  VfsResolver<Store, DeleteState> m_Resolver;
  const HostFS& m_HostFs;
};

}  // namespace usvfs::core
