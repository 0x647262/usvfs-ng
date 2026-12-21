#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

#include <logging.h>
#include <ntdll_declarations.h>
#include <stringcast.h>
#include <unicode_case.h>
#include <unicodestring.h>
#include <windows_sane.h>

#include "directory_enumerator.h"

namespace usvfs
{

namespace detail
{
  class SrwSharedLock
  {
  public:
    explicit SrwSharedLock(SRWLOCK& lock) noexcept : m_Lock(lock)
    {
      ::AcquireSRWLockShared(&m_Lock);
    }
    ~SrwSharedLock() noexcept { ::ReleaseSRWLockShared(&m_Lock); }
    SrwSharedLock(const SrwSharedLock&)            = delete;
    SrwSharedLock& operator=(const SrwSharedLock&) = delete;

  private:
    SRWLOCK& m_Lock;
  };

  class SrwUniqueLock
  {
  public:
    explicit SrwUniqueLock(SRWLOCK& lock) noexcept : m_Lock(lock)
    {
      ::AcquireSRWLockExclusive(&m_Lock);
    }
    ~SrwUniqueLock() noexcept { ::ReleaseSRWLockExclusive(&m_Lock); }
    SrwUniqueLock(const SrwUniqueLock&)            = delete;
    SrwUniqueLock& operator=(const SrwUniqueLock&) = delete;

  private:
    SRWLOCK& m_Lock;
  };

  // 2 KiB lock-free handle presence bitmap for 4-byte-aligned NT handles < 16384,
  // falling back to an atomic high-handle counter for synthetic/high handles.
  // Mutate ONLY while holding the owning registry/shard exclusive lock.
  class HandlePresenceBitmap
  {
  public:
    bool test(HANDLE handle) const noexcept
    {
      const uintptr_t raw = reinterpret_cast<uintptr_t>(handle);
      const uintptr_t idx = raw >> 2;
      if ((raw & 3u) == 0 && idx < kBitmapHandles) {
        return (m_Bits[idx >> 6].load(std::memory_order_acquire) &
                (uint64_t{1} << (idx & 63))) != 0;
      }
      return m_HighCount.load(std::memory_order_acquire) > 0;
    }

    void markInserted(HANDLE handle) noexcept
    {
      const uintptr_t raw = reinterpret_cast<uintptr_t>(handle);
      const uintptr_t idx = raw >> 2;
      if ((raw & 3u) == 0 && idx < kBitmapHandles) {
        m_Bits[idx >> 6].fetch_or(uint64_t{1} << (idx & 63), std::memory_order_release);
      } else {
        m_HighCount.fetch_add(1, std::memory_order_release);
      }
    }

    void markErased(HANDLE handle) noexcept
    {
      const uintptr_t raw = reinterpret_cast<uintptr_t>(handle);
      const uintptr_t idx = raw >> 2;
      if ((raw & 3u) == 0 && idx < kBitmapHandles) {
        m_Bits[idx >> 6].fetch_and(~(uint64_t{1} << (idx & 63)),
                                   std::memory_order_release);
      } else {
        m_HighCount.fetch_sub(1, std::memory_order_release);
      }
    }

  private:
    static constexpr size_t kBitmapWords   = 256;
    static constexpr size_t kBitmapHandles = kBitmapWords * 64;  // 16,384

    std::atomic<uint64_t> m_Bits[kBitmapWords]{};
    std::atomic<size_t> m_HighCount{0};
  };
}  // namespace detail

class MapTracker
{
public:
  std::wstring lookup(std::wstring_view fromPath) const
  {
    if (fromPath.empty() || m_ActiveCount.load(std::memory_order_acquire) == 0) {
      return {};
    }
    detail::SrwSharedLock lock(m_Lock);
    auto find = m_Map.find(fromPath);
    if (find != m_Map.end()) {
      return find->second;
    }
    return {};
  }

  bool contains(std::wstring_view fromPath) const
  {
    if (fromPath.empty() || m_ActiveCount.load(std::memory_order_acquire) == 0) {
      return false;
    }
    detail::SrwSharedLock lock(m_Lock);
    return m_Map.find(fromPath) != m_Map.end();
  }

  void insert(const std::wstring& fromPath, const std::wstring& toPath)
  {
    if (fromPath.empty()) {
      return;
    }
    detail::SrwUniqueLock lock(m_Lock);
    auto [it, inserted] = m_Map.emplace(fromPath, toPath);
    if (inserted) {
      m_ActiveCount.fetch_add(1, std::memory_order_release);
    } else {
      it->second = toPath;
    }
  }

  bool erase(std::wstring_view fromPath)
  {
    if (fromPath.empty() || m_ActiveCount.load(std::memory_order_acquire) == 0) {
      return false;
    }
    detail::SrwUniqueLock lock(m_Lock);
    auto it = m_Map.find(fromPath);
    if (it == m_Map.end()) {
      return false;
    }
    m_Map.erase(it);
    m_ActiveCount.fetch_sub(1, std::memory_order_release);
    return true;
  }

private:
  struct AsciiCIHash
  {
    using is_transparent = void;
    size_t operator()(std::wstring_view s) const noexcept
    {
      return shared::utf16HashCaseInsensitive(s, false);
    }
  };

  struct AsciiCIEqual
  {
    using is_transparent = void;
    bool operator()(std::wstring_view a, std::wstring_view b) const noexcept
    {
      return shared::utf16EqualsCaseInsensitive(a, b, false);
    }
  };

  mutable SRWLOCK m_Lock = SRWLOCK_INIT;
  std::unordered_map<std::wstring, std::wstring, AsciiCIHash, AsciiCIEqual> m_Map;
  std::atomic<size_t> m_ActiveCount{0};
};

// Declared in hooks/ntdll.h; forward-declared to avoid circular header includes.
extern NtClose_type orig_NtClose;

struct DirectorySearchInfo
{
  std::mutex mutex;
  HANDLE realDirHandle{INVALID_HANDLE_VALUE};
  VirtualDirectoryEnumerator enumerator;
  UnicodeString searchPattern;
  bool regularComplete{false};

  DirectorySearchInfo()                                      = default;
  DirectorySearchInfo(const DirectorySearchInfo&)            = delete;
  DirectorySearchInfo& operator=(const DirectorySearchInfo&) = delete;

  ~DirectorySearchInfo()
  {
    if (realDirHandle != INVALID_HANDLE_VALUE) {
      if (orig_NtClose != nullptr) {
        orig_NtClose(realDirHandle);
      } else if (::NtClose != nullptr) {
        ::NtClose(realDirHandle);
      } else {
        ::CloseHandle(realDirHandle);
      }
      realDirHandle = INVALID_HANDLE_VALUE;
    }
  }
};

// Thread-safe registry of active directory enumeration states.
// Entries are ref-counted via std::shared_ptr so closing a handle in NtClose
// cannot invalidate an active NtQueryDirectoryFile(Ex) call on another thread.
class DirectorySearchRegistry
{
public:
  bool isPotentiallyTracked(HANDLE handle) const noexcept
  {
    return m_Presence.test(handle);
  }

  std::shared_ptr<DirectorySearchInfo> getOrCreate(HANDLE handle, bool /*restartScan*/,
                                                   bool& outFirstSearch)
  {
    std::shared_ptr<DirectorySearchInfo> result;
    {
      detail::SrwUniqueLock lock(m_Lock);
      auto iter = m_Map.find(handle);
      if (iter == m_Map.end()) {
        outFirstSearch = true;
        result         = std::make_shared<DirectorySearchInfo>();
        m_Map.emplace(handle, result);
        m_Presence.markInserted(handle);
        m_ActiveCount.fetch_add(1, std::memory_order_release);
      } else {
        // Keep existing entry on RestartScan so callers can preserve searchPattern
        // when FileName is nullptr.
        outFirstSearch = false;
        result         = iter->second;
      }
    }
    return result;
  }

  bool erase(HANDLE handle)
  {
    if (!m_Presence.test(handle)) {
      return false;
    }

    std::shared_ptr<DirectorySearchInfo> retired;
    {
      detail::SrwUniqueLock lock(m_Lock);
      auto iter = m_Map.find(handle);
      if (iter == m_Map.end()) {
        return false;
      }
      retired = std::move(iter->second);
      m_Map.erase(iter);
      m_Presence.markErased(handle);
      m_ActiveCount.fetch_sub(1, std::memory_order_release);
    }

    // `retired` is destroyed outside m_Lock so CloseHandle cannot re-enter m_Lock.
    return true;
  }

  size_t activeCount() const noexcept
  {
    return m_ActiveCount.load(std::memory_order_acquire);
  }

private:
  mutable SRWLOCK m_Lock = SRWLOCK_INIT;
  std::unordered_map<HANDLE, std::shared_ptr<DirectorySearchInfo>> m_Map;
  detail::HandlePresenceBitmap m_Presence;
  std::atomic<size_t> m_ActiveCount{0};
};

struct SearchHandleEntry
{
  std::wstring virtualPath;
  std::wstring redirectedPath;
};

// Maps handles opened for directory searching to the original virtual search path
// and (when redirected) the physical backing directory path opened by FileHandle.
class SearchHandleRegistry
{
public:
  bool isPotentiallyTracked(HANDLE handle) const noexcept
  {
    return m_Presence.test(handle);
  }

  std::optional<SearchHandleEntry> lookup(HANDLE handle) const
  {
    if (!m_Presence.test(handle)) {
      return std::nullopt;
    }
    detail::SrwSharedLock lock(m_Lock);
    auto iter = m_Map.find(handle);
    if (iter == m_Map.end()) {
      return std::nullopt;
    }
    return iter->second;
  }

  void insert(HANDLE handle, std::wstring virtualPath, std::wstring redirectedPath = {})
  {
    detail::SrwUniqueLock lock(m_Lock);
    SearchHandleEntry entry{std::move(virtualPath), std::move(redirectedPath)};
    auto [iter, inserted] = m_Map.emplace(handle, std::move(entry));
    if (inserted) {
      m_Presence.markInserted(handle);
      m_ActiveCount.fetch_add(1, std::memory_order_release);
    } else {
      iter->second = std::move(entry);
    }
  }

  bool erase(HANDLE handle)
  {
    if (!m_Presence.test(handle)) {
      return false;
    }
    detail::SrwUniqueLock lock(m_Lock);
    if (m_Map.erase(handle) == 0) {
      return false;
    }
    m_Presence.markErased(handle);
    m_ActiveCount.fetch_sub(1, std::memory_order_release);
    return true;
  }

  size_t activeCount() const noexcept
  {
    return m_ActiveCount.load(std::memory_order_acquire);
  }

private:
  mutable SRWLOCK m_Lock = SRWLOCK_INIT;
  std::unordered_map<HANDLE, SearchHandleEntry> m_Map;
  detail::HandlePresenceBitmap m_Presence;
  std::atomic<size_t> m_ActiveCount{0};
};

// Tracks open disk handles to their NT paths for relative opens and name queries.
// Uses a 2 KiB lock-free presence bitmap for low handles + 64 sharded SRWLOCK
// buckets storing compact std::wstring entries instead of 568-byte UnicodeStrings.
class HandlePathTracker
{
public:
  using handle_type = HANDLE;
  using info_type   = UnicodeString;

  HandlePathTracker() { insertCurrentDirectory(); }

  info_type lookup(handle_type handle) const
  {
    if (!isPotentiallyTracked(handle)) {
      return {};
    }
    const Shard& shard = m_Shards[shardIndex(handle)];
    detail::SrwSharedLock lock(shard.lock);
    auto find = shard.paths.find(handle);
    if (find != shard.paths.end()) {
      return info_type(find->second.c_str(), find->second.size());
    }
    return {};
  }

  bool isPotentiallyTracked(handle_type handle) const noexcept
  {
    if (!validHandle(handle)) {
      return false;
    }
    return m_Presence.test(handle);
  }

  void insert(handle_type handle, const info_type& info)
  {
    if (!validHandle(handle)) {
      return;
    }
    const std::wstring_view v = info.view();

    Shard& shard = m_Shards[shardIndex(handle)];
    detail::SrwUniqueLock lock(shard.lock);
    auto [iter, inserted] = shard.paths.emplace(handle, std::wstring(v));
    if (inserted) {
      m_Presence.markInserted(handle);
    } else {
      iter->second.assign(v.data(), v.size());
    }
  }

  void erase(handle_type handle)
  {
    if (!validHandle(handle)) {
      return;
    }
    if (!m_Presence.test(handle) &&
        m_PendingDeleteCount.load(std::memory_order_acquire) == 0) {
      return;
    }

    Shard& shard = m_Shards[shardIndex(handle)];
    detail::SrwUniqueLock lock(shard.lock);
    if (shard.paths.erase(handle) > 0) {
      m_Presence.markErased(handle);
    }
    if (shard.pendingDeletes.erase(handle) > 0) {
      m_PendingDeleteCount.fetch_sub(1, std::memory_order_release);
    }
  }

  void markPendingDelete(handle_type handle, bool pending)
  {
    if (!validHandle(handle)) {
      return;
    }
    Shard& shard = m_Shards[shardIndex(handle)];
    detail::SrwUniqueLock lock(shard.lock);
    if (pending) {
      if (shard.pendingDeletes.insert(handle).second) {
        m_PendingDeleteCount.fetch_add(1, std::memory_order_release);
      }
    } else if (shard.pendingDeletes.erase(handle) > 0) {
      m_PendingDeleteCount.fetch_sub(1, std::memory_order_release);
    }
  }

  bool takePendingDelete(handle_type handle)
  {
    if (!validHandle(handle) ||
        m_PendingDeleteCount.load(std::memory_order_acquire) == 0) {
      return false;
    }
    Shard& shard = m_Shards[shardIndex(handle)];
    detail::SrwUniqueLock lock(shard.lock);
    if (shard.pendingDeletes.erase(handle) > 0) {
      m_PendingDeleteCount.fetch_sub(1, std::memory_order_release);
      return true;
    }
    return false;
  }

  bool hasPendingDeletes() const noexcept
  {
    return m_PendingDeleteCount.load(std::memory_order_acquire) > 0;
  }

  static bool validHandle(handle_type handle) noexcept
  {
    return handle != nullptr && handle != INVALID_HANDLE_VALUE;
  }

  void insertCurrentDirectory()
  {
    ntdll_declarations_init();

    UNICODE_STRING p{};
    RTL_RELATIVE_NAME r{};
    NTSTATUS status =
        RtlDosPathNameToRelativeNtPathName_U_WithStatus(L"x", &p, nullptr, &r);
    if (status >= 0) {
      if (r.ContainingDirectory && p.Buffer) {
        size_t len  = p.Length / sizeof(WCHAR);
        size_t trim = strlen("\\x") + (len > 0 && p.Buffer[len - 1] ? 0 : 1);
        if (len > trim) {
          insert(r.ContainingDirectory, info_type(p.Buffer, len - trim));
        }
      }
      RtlReleaseRelativeName(&r);
      if (p.Buffer) {
        ::HeapFree(::GetProcessHeap(), 0, p.Buffer);
      }
    }
  }

private:
  static constexpr size_t kShardCount = 64;

  static size_t shardIndex(handle_type handle) noexcept
  {
    return (reinterpret_cast<uintptr_t>(handle) >> 2) & (kShardCount - 1);
  }

  struct Shard
  {
    mutable SRWLOCK lock = SRWLOCK_INIT;
    std::unordered_map<handle_type, std::wstring> paths;
    std::unordered_set<handle_type> pendingDeletes;
  };

  Shard m_Shards[kShardCount];
  detail::HandlePresenceBitmap m_Presence;
  std::atomic<size_t> m_PendingDeleteCount{0};
};

// Tracks the virtualized per-drive current working directory.
class CurrentDirectoryTracker
{
public:
  bool get(std::wstring& currentDir, const wchar_t* forRelativePath = nullptr) const
  {
    int index = m_CurrentDrive.load(std::memory_order_relaxed);
    if (forRelativePath && *forRelativePath && forRelativePath[1] == L':') {
      if (!getDriveIndex(forRelativePath, index)) {
        spdlog::get("usvfs")->warn(
            "CurrentDirectoryTracker::get() invalid drive letter: {}, will use current "
            "drive {}",
            shared::string_cast<std::string>(forRelativePath),
            static_cast<char>('A' + index));
      }
    }
    if (index < 0 || index >= kDriveCount) {
      return false;
    }

    detail::SrwSharedLock lock(m_Lock);
    if (m_PerDrive[index].empty()) {
      return false;
    }
    currentDir = m_PerDrive[index];
    return true;
  }

  bool set(const std::wstring& currentDir)
  {
    int index = -1;
    bool good = !currentDir.empty() && getDriveIndex(currentDir.c_str(), index) &&
                currentDir.size() >= 2 && currentDir[1] == L':';
    detail::SrwUniqueLock lock(m_Lock);
    m_CurrentDrive.store(good ? index : -1, std::memory_order_relaxed);
    if (good) {
      m_PerDrive[index] = currentDir;
    }
    return good;
  }

  void setVirtualized(std::wstring_view virtualPath, std::wstring_view physicalPath)
  {
    std::wstring virt = stripTrailingSlashExceptRoot(virtualPath);
    std::wstring phys = stripTrailingSlashExceptRoot(physicalPath);
    const bool virtualized =
        !virt.empty() && !phys.empty() && !asciiIEquals(virt, phys);
    detail::SrwUniqueLock lock(m_Lock);
    if (virtualized) {
      m_VirtualCwd  = std::move(virt);
      m_PhysicalCwd = std::move(phys);
    } else {
      m_VirtualCwd.clear();
      m_PhysicalCwd.clear();
    }
    m_IsVirtualized.store(virtualized, std::memory_order_release);
  }

  void clearVirtualized() noexcept
  {
    detail::SrwUniqueLock lock(m_Lock);
    m_VirtualCwd.clear();
    m_PhysicalCwd.clear();
    m_IsVirtualized.store(false, std::memory_order_release);
  }

  bool isVirtualized() const noexcept
  {
    return m_IsVirtualized.load(std::memory_order_relaxed);
  }

  bool remapPhysicalPrefixToVirtual(std::wstring_view dosPath,
                                    std::wstring& outVirtual) const
  {
    if (!m_IsVirtualized.load(std::memory_order_acquire)) {
      return false;
    }
    detail::SrwSharedLock lock(m_Lock);
    if (m_PhysicalCwd.empty() || m_VirtualCwd.empty() ||
        dosPath.size() < m_PhysicalCwd.size()) {
      return false;
    }
    if (!asciiIEquals(dosPath.substr(0, m_PhysicalCwd.size()), m_PhysicalCwd)) {
      return false;
    }

    const bool physEndsWithSlash =
        m_PhysicalCwd.back() == L'\\' || m_PhysicalCwd.back() == L'/';
    const std::wstring_view tail = dosPath.substr(m_PhysicalCwd.size());
    if (!tail.empty() && !physEndsWithSlash && tail.front() != L'\\' &&
        tail.front() != L'/') {
      return false;
    }

    outVirtual = m_VirtualCwd;
    if (!tail.empty()) {
      const bool virtEndsWithSlash =
          !outVirtual.empty() &&
          (outVirtual.back() == L'\\' || outVirtual.back() == L'/');
      const bool tailStartsWithSlash = tail.front() == L'\\' || tail.front() == L'/';
      if (!virtEndsWithSlash && !tailStartsWithSlash) {
        outVirtual.push_back(L'\\');
      } else if (virtEndsWithSlash && tailStartsWithSlash) {
        outVirtual.pop_back();
      }
      outVirtual.append(tail);
    }
    return true;
  }

private:
  static constexpr int kDriveCount = 'z' - 'a' + 1;

  static bool asciiIEquals(std::wstring_view a, std::wstring_view b) noexcept
  {
    return shared::utf16EqualsCaseInsensitive(a, b, true);
  }

  static std::wstring stripTrailingSlashExceptRoot(std::wstring_view p)
  {
    while (p.size() > 3 && (p.back() == L'\\' || p.back() == L'/')) {
      p.remove_suffix(1);
    }
    return std::wstring(p);
  }

  static bool getDriveIndex(const wchar_t* path, int& index) noexcept
  {
    if (*path >= L'a' && *path <= L'z') {
      index = *path - L'a';
    } else if (*path >= L'A' && *path <= L'Z') {
      index = *path - L'A';
    } else {
      return false;
    }
    return true;
  }

  mutable SRWLOCK m_Lock = SRWLOCK_INIT;
  std::wstring m_PerDrive[kDriveCount];
  std::wstring m_VirtualCwd;
  std::wstring m_PhysicalCwd;
  std::atomic<int> m_CurrentDrive{-1};
  std::atomic<bool> m_IsVirtualized{false};
};

// Strongly-typed, self-synchronized aggregate of per-process hook state.
// Replaces HookContext::m_CustomData (boost::any map) and file-scope globals.
class ProcessHookState
{
public:
  DirectorySearchRegistry& directorySearches() noexcept { return m_DirectorySearches; }
  const DirectorySearchRegistry& directorySearches() const noexcept
  {
    return m_DirectorySearches;
  }

  SearchHandleRegistry& searchHandles() noexcept { return m_SearchHandles; }
  const SearchHandleRegistry& searchHandles() const noexcept { return m_SearchHandles; }

  HandlePathTracker& handlePaths() noexcept { return m_HandlePaths; }
  const HandlePathTracker& handlePaths() const noexcept { return m_HandlePaths; }

  CurrentDirectoryTracker& currentDirectory() noexcept { return m_CurrentDirectory; }
  const CurrentDirectoryTracker& currentDirectory() const noexcept
  {
    return m_CurrentDirectory;
  }

  MapTracker& deleteTracker() noexcept { return m_DeleteTracker; }
  const MapTracker& deleteTracker() const noexcept { return m_DeleteTracker; }

  MapTracker& fakeDirTracker() noexcept { return m_FakeDirTracker; }
  const MapTracker& fakeDirTracker() const noexcept { return m_FakeDirTracker; }

  bool isHandleTrackedFast(HANDLE handle) const noexcept
  {
    if (!HandlePathTracker::validHandle(handle)) {
      return false;
    }
    return m_HandlePaths.isPotentiallyTracked(handle) ||
           m_HandlePaths.hasPendingDeletes() ||
           m_DirectorySearches.isPotentiallyTracked(handle) ||
           m_SearchHandles.isPotentiallyTracked(handle);
  }

  // Cleans up per-handle tracking state on NtClose without calling GetFileType()
  // or acquiring HookContext's lock. Returns true if search state was removed.
  bool onHandleClosed(HANDLE handle)
  {
    if (!HandlePathTracker::validHandle(handle)) {
      return false;
    }

    bool removedSearch = false;
    if (m_DirectorySearches.activeCount() > 0) {
      removedSearch |= m_DirectorySearches.erase(handle);
    }
    if (m_SearchHandles.activeCount() > 0) {
      removedSearch |= m_SearchHandles.erase(handle);
    }
    m_HandlePaths.erase(handle);
    return removedSearch;
  }

private:
  DirectorySearchRegistry m_DirectorySearches;
  SearchHandleRegistry m_SearchHandles;
  HandlePathTracker m_HandlePaths;
  CurrentDirectoryTracker m_CurrentDirectory;
  MapTracker m_DeleteTracker;
  MapTracker m_FakeDirTracker;
};

}  // namespace usvfs
