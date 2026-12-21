#include "semaphore.h"

#include <cassert>
#include <intrin.h>

namespace usvfs
{
namespace
{

  struct LockDepthEntry
  {
    const ReentrantSRWLock* lock;
    uint32_t sharedDepth;
    uint32_t exclusiveDepth;
    bool holdsExclusive;
  };

  struct ThreadLockTable
  {
    static constexpr size_t MaxTrackedLocks = 16;
    LockDepthEntry entries[MaxTrackedLocks];
    size_t count;

    LockDepthEntry* find(const ReentrantSRWLock* lock) noexcept
    {
      for (size_t i = 0; i < count; ++i) {
        if (entries[i].lock == lock) {
          return &entries[i];
        }
      }
      return nullptr;
    }

    LockDepthEntry& findOrAdd(const ReentrantSRWLock* lock) noexcept
    {
      if (auto* existing = find(lock)) {
        return *existing;
      }
      if (count >= MaxTrackedLocks) {
        // Fail fast in both Debug and Release instead of overflowing TLS memory.
        __fastfail(FAST_FAIL_FATAL_APP_EXIT);
      }
      auto& entry          = entries[count++];
      entry.lock           = lock;
      entry.sharedDepth    = 0;
      entry.exclusiveDepth = 0;
      entry.holdsExclusive = false;
      return entry;
    }

    void remove(LockDepthEntry* entry) noexcept
    {
      assert(entry >= entries && entry < entries + count);
      const size_t idx = static_cast<size_t>(entry - entries);
      --count;
      if (idx < count) {
        entries[idx] = entries[count];
      }
      entries[count] = LockDepthEntry{nullptr, 0, 0, false};
    }
  };

  thread_local ThreadLockTable t_LockTable{};

}  // namespace

void ReentrantSRWLock::lockShared()
{
  auto& entry = t_LockTable.findOrAdd(this);
  if (entry.exclusiveDepth > 0 || entry.sharedDepth > 0) {
    ++entry.sharedDepth;
    return;
  }

  ::AcquireSRWLockShared(&m_Lock);
  entry.sharedDepth    = 1;
  entry.holdsExclusive = false;
}

void ReentrantSRWLock::unlockShared()
{
  auto* entry = t_LockTable.find(this);
  assert(entry != nullptr && entry->sharedDepth > 0);
  if (entry == nullptr || entry->sharedDepth == 0) {
    return;
  }

  --entry->sharedDepth;
  if (entry->sharedDepth == 0 && entry->exclusiveDepth == 0) {
    const bool releaseExcl = entry->holdsExclusive;
    t_LockTable.remove(entry);
    if (releaseExcl) {
      ::ReleaseSRWLockExclusive(&m_Lock);
    } else {
      ::ReleaseSRWLockShared(&m_Lock);
    }
  }
}

void ReentrantSRWLock::lockExclusive()
{
  auto& entry = t_LockTable.findOrAdd(this);
  if (entry.exclusiveDepth > 0) {
    ++entry.exclusiveDepth;
    return;
  }

  assert(entry.sharedDepth == 0 &&
         "Cannot upgrade ReentrantSRWLock from shared to exclusive implicitly; "
         "use runExclusiveFromShared()");

  ::AcquireSRWLockExclusive(&m_Lock);
  entry.exclusiveDepth = 1;
  entry.holdsExclusive = true;
}

void ReentrantSRWLock::unlockExclusive()
{
  auto* entry = t_LockTable.find(this);
  assert(entry != nullptr && entry->exclusiveDepth > 0);
  if (entry == nullptr || entry->exclusiveDepth == 0) {
    return;
  }

  --entry->exclusiveDepth;
  if (entry->exclusiveDepth == 0) {
    if (entry->sharedDepth > 0) {
      // Guard against releasing the OS exclusive lock while a nested shared
      // acquisition is still live; unlockShared() will release it cleanly.
      assert(false && "ReentrantSRWLock::unlockExclusive called with sharedDepth > 0");
      return;
    }
    const bool releaseExcl = entry->holdsExclusive;
    t_LockTable.remove(entry);
    if (releaseExcl) {
      ::ReleaseSRWLockExclusive(&m_Lock);
    } else {
      ::ReleaseSRWLockShared(&m_Lock);
    }
  }
}

ReentrantSRWLock::UpgradeState ReentrantSRWLock::beginUpgrade()
{
  auto* entry = t_LockTable.find(this);
  assert(entry != nullptr && (entry->sharedDepth > 0 || entry->exclusiveDepth > 0));
  if (entry == nullptr) {
    return UpgradeState::NestedSharedCannotUpgrade;
  }

  if (entry->exclusiveDepth > 0) {
    return UpgradeState::AlreadyExclusive;
  }

  if (entry->sharedDepth != 1) {
    return UpgradeState::NestedSharedCannotUpgrade;
  }

  // Drop the sole shared lock before acquiring exclusive (Windows SRWLOCK has
  // no atomic upgrade; callers must re-check shared state inside fn).
  t_LockTable.remove(entry);
  ::ReleaseSRWLockShared(&m_Lock);

  ::AcquireSRWLockExclusive(&m_Lock);
  auto& newEntry          = t_LockTable.findOrAdd(this);
  newEntry.exclusiveDepth = 1;
  newEntry.holdsExclusive = true;
  return UpgradeState::Upgraded;
}

}  // namespace usvfs
