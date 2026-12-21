#pragma once

#include <atomic>
#include <cstdint>
#include <exception>
#include <type_traits>
#include <utility>

#include <exceptionex.h>
#include <logging.h>

#include "hookcallcontext.h"

namespace usvfs
{

// Unique per-hook bit index in t_ActiveHooks (uint64_t).
// Tracks re-entrancy even for NO_GROUP hooks (CreateDirectoryW,
// Get/SetCurrentDirectoryW, NtTerminateProcess) once hooks call orig_* directly instead
// of TrampolinePool::barrier.
enum class HookId : uint8_t
{
  CreateDirectoryW = 0,

  GetCurrentDirectoryA,
  GetCurrentDirectoryW,
  SetCurrentDirectoryA,
  SetCurrentDirectoryW,

  ExitProcess,
  CreateProcessInternalW,

  MoveFileA,
  MoveFileW,
  MoveFileExA,
  MoveFileExW,
  MoveFileWithProgressA,
  MoveFileWithProgressW,

  CopyFileExW,
  CopyFile2,

  GetPrivateProfileStringA,
  GetPrivateProfileStringW,
  GetPrivateProfileSectionA,
  GetPrivateProfileSectionW,
  WritePrivateProfileStringA,
  WritePrivateProfileStringW,

  GetFullPathNameA,
  GetFullPathNameW,

  FindFirstFileExW,

  LoadLibraryExA,
  LoadLibraryExW,

  GetModuleFileNameA,
  GetModuleFileNameW,

  NtQueryFullAttributesFile,
  NtQueryAttributesFile,
  NtQueryDirectoryFile,
  NtQueryDirectoryFileEx,
  NtQueryObject,
  NtQueryInformationFile,
  NtQueryInformationByName,
  NtSetInformationFile,
  NtDeleteFile,
  NtOpenFile,
  NtCreateFile,
  NtClose,
  NtTerminateProcess,

  Count
};

static_assert(static_cast<size_t>(HookId::Count) <= 64,
              "HookId must fit in thread_local uint64_t t_ActiveHooks");

namespace detail
{

  template <MutExHookGroup Group>
  constexpr uint32_t kHookGroupBit =
      (Group == MutExHookGroup::NO_GROUP) ? 0u : (1u << static_cast<uint32_t>(Group));

  template <HookId Id>
  constexpr uint64_t kHookIdBit = 1ull << static_cast<uint64_t>(Id);

  template <MutExHookGroup Group, HookId Id>
  inline bool isHookBypassed() noexcept
  {
    if (g_HooksDisabled.load(std::memory_order_relaxed)) {
      return true;
    }
    if ((t_ActiveHooks & kHookIdBit<Id>) != 0) {
      return true;
    }
    if constexpr (Group != MutExHookGroup::NO_GROUP) {
      constexpr uint32_t blockMask =
          kHookGroupBit<MutExHookGroup::ALL_GROUPS> | kHookGroupBit<Group>;
      if ((t_ActiveGroups & blockMask) != 0) {
        return true;
      }
    }
    return false;
  }

  template <MutExHookGroup Group, HookId Id>
  struct HookBitGuard
  {
    HookBitGuard() noexcept
    {
      t_ActiveHooks |= kHookIdBit<Id>;
      if constexpr (Group != MutExHookGroup::NO_GROUP) {
        t_ActiveGroups |= kHookGroupBit<Group>;
      }
    }

    ~HookBitGuard() noexcept
    {
      if constexpr (Group != MutExHookGroup::NO_GROUP) {
        t_ActiveGroups &= ~kHookGroupBit<Group>;
      }
      t_ActiveHooks &= ~kHookIdBit<Id>;
    }

    HookBitGuard(const HookBitGuard&)            = delete;
    HookBitGuard& operator=(const HookBitGuard&) = delete;
  };

  struct RestoreLastErrorGuard
  {
    DWORD value;
    explicit RestoreLastErrorGuard(DWORD v) noexcept : value(v) {}
    ~RestoreLastErrorGuard() noexcept { ::SetLastError(value); }
    RestoreLastErrorGuard(const RestoreLastErrorGuard&)            = delete;
    RestoreLastErrorGuard& operator=(const RestoreLastErrorGuard&) = delete;
  };

}  // namespace detail

// Executes an NT API hook with:
//   - Lock-free / SEH-free fast bypass when disabled or re-entrant.
//   - Unconditional preservation of caller's TEB->LastErrorValue across the hook.
//   - Group + per-hook bit tracking in trivially-initialized TLS.
template <MutExHookGroup Group, HookId Id, typename BypassFn, typename BodyFn>
auto executeNtHook(const char* funcName, BypassFn&& bypassFn, BodyFn&& bodyFn)
    -> std::invoke_result_t<BypassFn>
{
  using ReturnT = std::invoke_result_t<BypassFn>;

  // Checked BEFORE entering any try/catch block (zero x86 FS:[0] SEH on passthrough).
  if (detail::isHookBypassed<Group, Id>()) {
    return bypassFn();
  }

  const DWORD callerLastError = ::GetLastError();
  detail::RestoreLastErrorGuard restoreNtError(callerLastError);
  detail::HookBitGuard<Group, Id> guard;

  ReturnT result{};
  try {
    HookCallContext callContext(HookCallContext::PreAcquiredTag{}, Group,
                                callerLastError);
    result = bodyFn(callContext);
  } catch (const std::exception& e) {
    spdlog::get("usvfs")->error("exception in {0}: {1}", funcName, e.what());
    logExtInfo(e);
  }
  return result;
}

// Executes a Win32 API hook with:
//   - Lock-free / SEH-free fast bypass when disabled or re-entrant.
//   - Clean LastError capture before the hook and restore via HookCallContext.
//   - Group + per-hook bit tracking in trivially-initialized TLS.
template <MutExHookGroup Group, HookId Id, typename BypassFn, typename BodyFn>
auto executeWin32Hook(const char* funcName, BypassFn&& bypassFn, BodyFn&& bodyFn,
                      std::invoke_result_t<BypassFn> fallback = {})
    -> std::invoke_result_t<BypassFn>
{
  using ReturnT = std::invoke_result_t<BypassFn>;

  // Checked BEFORE entering any try/catch block (zero x86 FS:[0] SEH on passthrough).
  if (detail::isHookBypassed<Group, Id>()) {
    return bypassFn();
  }

  const DWORD callerLastError = ::GetLastError();
  detail::HookBitGuard<Group, Id> guard;

  ReturnT result = fallback;
  try {
    HookCallContext callContext(HookCallContext::PreAcquiredTag{}, Group,
                                callerLastError);
    result = bodyFn(callContext);
  } catch (const std::exception& e) {
    spdlog::get("usvfs")->error("exception in {0}: {1}", funcName, e.what());
    logExtInfo(e);
  }
  return result;
}

template <MutExHookGroup Group, HookId Id, typename BypassFn, typename BodyFn>
void executeWin32VoidHook(const char* funcName, BypassFn&& bypassFn, BodyFn&& bodyFn)
{
  if (detail::isHookBypassed<Group, Id>()) {
    bypassFn();
    return;
  }

  const DWORD callerLastError = ::GetLastError();
  detail::HookBitGuard<Group, Id> guard;

  try {
    HookCallContext callContext(HookCallContext::PreAcquiredTag{}, Group,
                                callerLastError);
    bodyFn(callContext);
  } catch (const std::exception& e) {
    spdlog::get("usvfs")->error("exception in {0}: {1}", funcName, e.what());
    logExtInfo(e);
  }
}

}  // namespace usvfs
