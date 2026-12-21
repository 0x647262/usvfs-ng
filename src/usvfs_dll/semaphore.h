#pragma once

#include <cstdint>
#include <windows_sane.h>

namespace usvfs
{

// Re-entrant reader-writer lock backed by Windows SRWLOCK.
// Tracks per-thread shared and exclusive recursion depth in a trivially
// destructible thread_local table (safe across DLL teardown, zero heap alloc).
//
// Supported re-entrancy:
//   - lockShared() inside lockShared() or lockExclusive()
//   - lockExclusive() inside lockExclusive()
//   - runExclusiveFromShared(fn) when sharedDepth == 1 and exclusiveDepth == 0
class ReentrantSRWLock
{
public:
  ReentrantSRWLock()                                   = default;
  ~ReentrantSRWLock()                                  = default;
  ReentrantSRWLock(const ReentrantSRWLock&)            = delete;
  ReentrantSRWLock& operator=(const ReentrantSRWLock&) = delete;

  void lockShared();
  void unlockShared();

  void lockExclusive();
  void unlockExclusive();

  // Safely transitions a single-depth shared holder to exclusive to run `fn`,
  // then drops exclusive and re-acquires shared before returning (even if `fn`
  // throws). If already exclusive, runs `fn` directly.
  // Returns false without running `fn` if nested sharedDepth > 1.
  template <typename Fn>
  bool runExclusiveFromShared(Fn&& fn)
  {
    const UpgradeState state = beginUpgrade();
    if (state == UpgradeState::NestedSharedCannotUpgrade) {
      return false;
    }
    if (state == UpgradeState::AlreadyExclusive) {
      fn();
      return true;
    }

    struct RestoreSharedGuard
    {
      ReentrantSRWLock* self;
      ~RestoreSharedGuard()
      {
        self->unlockExclusive();
        self->lockShared();
      }
    } guard{this};

    fn();
    return true;
  }

private:
  enum class UpgradeState : uint8_t
  {
    Upgraded,
    AlreadyExclusive,
    NestedSharedCannotUpgrade,
  };

  UpgradeState beginUpgrade();

  SRWLOCK m_Lock = SRWLOCK_INIT;
};

}  // namespace usvfs
