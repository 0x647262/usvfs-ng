#pragma once

#include <atomic>
#include <charconv>
#include <cstdint>
#include <intrin.h>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <vector>

#include <boost/interprocess/shared_memory_object.hpp>

#include "directory_tree.h"
#include "shared_memory.h"

namespace usvfs::shared
{

// Trait controlling whether TreeContainer::unassign() may skip per-node SHM
// destruction and let OS unmap reclaim the entire segment in O(1).
// Specialize to std::false_type if a custom NodeDataT owns non-SHM resources.
template <typename T>
struct HasTrivialShmTeardown : std::true_type
{};

// Smart pointer to top-level DirectoryTrees in shared memory.
// Cross-process synchronization uses a crash-safe per-process reader-slot RW lock:
//   - Readers claim a cache-line-padded slot in TreeMeta::readerSlots[] and use a
//     Dekker-ordered user-mode atomic counter (zero syscalls on the hot path).
//   - Writers acquire a named Windows Mutex (`Local\usvfs_tree_mutex_*`), publish
//     `writerActive = 1`, and drain active reader slots before mutating SHM.
//   - Crash recovery works in BOTH directions:
//       * Dead writer: `WAIT_ABANDONED` on the mutex clears `writerActive = 0`
//         (probed by both writers and spinning readers).
//       * Dead reader: `drainReaders()` checks PID liveness via `OpenProcess` +
//         `WaitForSingleObject(0)` and reclaims dead processes' slots.
// Also hosts a wait-free, non-reallocating chunked prefix pool in SHM so leaf
// file nodes store a 4-byte `prefixIndex` instead of repeating full source paths.
template <typename TreeT>
class TreeContainer
{
  struct TreeMeta;

public:
  static constexpr uint32_t kPrefixChunkSize = 512;
  static constexpr uint32_t kMaxPrefixChunks = 64;
  static constexpr uint32_t kMaxPrefixes     = kPrefixChunkSize * kMaxPrefixChunks;
  static constexpr uint32_t kNoPrefix        = std::numeric_limits<uint32_t>::max();
  static constexpr uint32_t kMaxReaderSlots  = 64;
  static constexpr uint32_t kOverflowSlot    = kMaxReaderSlots;

  class SharedReadLock;
  class SharedWriteLock;

  struct PrefixChunk
  {
    OffsetPtrT<StringT> slots[kPrefixChunkSize];

    PrefixChunk() noexcept
    {
      for (auto& s : slots) {
        s = nullptr;
      }
    }
  };

  struct PrefixChunkTable
  {
    OffsetPtrT<PrefixChunk> chunks[kMaxPrefixChunks];

    PrefixChunkTable() noexcept
    {
      for (auto& c : chunks) {
        c = nullptr;
      }
    }
  };

  TreeContainer(const std::string& SHMName, size_t size = 64 * 1024)
      : m_TreeMeta(nullptr), m_SHMName(SHMName)
  {
    std::locale global_loc = std::locale();
    std::locale loc(global_loc, new fs::detail::utf8_codecvt_facet);
    fs::path::imbue(loc);

    if (!parseSHMName(m_SHMName)) {
      m_SHMName += "_1";
    }

    const std::wstring mutexName = makeWriterMutexName(m_SHMName);
    m_CrossProcessMutex          = ::CreateMutexW(nullptr, FALSE, mutexName.c_str());
    if (m_CrossProcessMutex == nullptr) {
      spdlog::get("usvfs")->error(
          "failed to create cross-process tree mutex for {} (err={})", m_SHMName,
          ::GetLastError());
    }

    createOrOpen(m_SHMName, size);

    spdlog::get("usvfs")->info("attached to {0} with {1} nodes, size {2}", m_SHMName,
                               m_TreeMeta->tree->numNodesRecursive(),
                               byte_string(m_SHM->get_size()));
  }

  TreeContainer(const TreeContainer&)            = delete;
  TreeContainer& operator=(const TreeContainer&) = delete;

  ~TreeContainer()
  {
    releaseReaderSlot(m_TreeMeta, m_ReaderSlot, m_SharedSlot);
    if (unassign(m_SHM, m_TreeMeta)) {
      bi::shared_memory_object::remove(m_SHMName.c_str());
    }
    if (m_CrossProcessMutex != nullptr) {
      ::CloseHandle(m_CrossProcessMutex);
      m_CrossProcessMutex = nullptr;
    }
  }

  VoidAllocatorT allocator() { return VoidAllocatorT(m_SHM->get_segment_manager()); }

  template <typename... Arguments>
  typename TreeT::DataT create(Arguments&&... args)
  {
    return TreeT::DataT(std::forward<Arguments>(args)..., allocator());
  }

  uint64_t generation() const noexcept { return m_LocalGeneration; }

  // Interns a directory prefix string into the wait-free chunked SHM pool.
  // Never reallocates or moves existing StringT slots.
  uint32_t internPrefix(std::string_view dirPrefix)
  {
    for (;;) {
      try {
        SharedWriteLock lock(this);
        return internPrefixLocked(lock, dirPrefix);
      } catch (const bi::bad_alloc&) {
      }

      reassign();
    }
  }

  // Must be called while holding `lock`. Throws bi::bad_alloc if the SHM
  // segment is full so the caller can drop `lock` and invoke grow().
  uint32_t internPrefixLocked(const SharedWriteLock& /*lock*/,
                              std::string_view dirPrefix)
  {
    const uint32_t curEpoch =
        m_TreeMeta->prefixEpoch.load(std::memory_order_acquire);
    if (m_PrefixCacheGen != m_LocalGeneration || m_PrefixCacheEpoch != curEpoch) {
      m_LocalPrefixCache.clear();
      m_PrefixCacheGen   = m_LocalGeneration;
      m_PrefixCacheEpoch = curEpoch;
    }

    if (auto it = m_LocalPrefixCache.find(dirPrefix); it != m_LocalPrefixCache.end()) {
      return it->second;
    }

    PrefixChunkTable* table = m_TreeMeta->prefixChunks.get();
    const uint32_t count    = m_TreeMeta->prefixCount.load(std::memory_order_relaxed);

    for (uint32_t i = 0; i < count; ++i) {
      const PrefixChunk* chunk = table->chunks[i / kPrefixChunkSize].get();
      const StringT* s =
          chunk != nullptr ? chunk->slots[i % kPrefixChunkSize].get() : nullptr;
      if (s != nullptr && std::string_view(s->data(), s->size()) == dirPrefix) {
        m_LocalPrefixCache.emplace(std::string(dirPrefix), i);
        return i;
      }
    }

    if (count >= kMaxPrefixes) {
      USVFS_THROW_EXCEPTION(
          usage_error() << ex_msg("SHM interned prefix table full"));
    }

    const uint32_t chunkIdx = count / kPrefixChunkSize;
    const uint32_t slotIdx  = count % kPrefixChunkSize;
    SegmentManagerT* segMgr = m_SHM->get_segment_manager();

    if (table->chunks[chunkIdx] == nullptr) {
      table->chunks[chunkIdx] =
          segMgr->construct<PrefixChunk>(bi::anonymous_instance)();
    }

    StringT* slotStr = segMgr->construct<StringT>(bi::anonymous_instance)(
        dirPrefix.data(), dirPrefix.size(), CharAllocatorT(segMgr));
    table->chunks[chunkIdx]->slots[slotIdx] = slotStr;

    // Publish count with release semantics AFTER slot StringT is fully written.
    m_TreeMeta->prefixCount.store(count + 1, std::memory_order_release);
    m_LocalPrefixCache.emplace(std::string(dirPrefix), count);
    return count;
  }

  // Wait-free, lock-free read of an interned directory prefix.
  std::string_view prefixAt(uint32_t idx) const noexcept
  {
    if (m_TreeMeta == nullptr || m_TreeMeta->prefixChunks == nullptr) {
      return {};
    }
    const uint32_t count = m_TreeMeta->prefixCount.load(std::memory_order_acquire);
    if (idx >= count || idx >= kMaxPrefixes) {
      return {};
    }
    const PrefixChunk* chunk =
        m_TreeMeta->prefixChunks->chunks[idx / kPrefixChunkSize].get();
    if (chunk == nullptr) {
      return {};
    }
    const StringT* s = chunk->slots[idx % kPrefixChunkSize].get();
    if (s == nullptr) {
      return {};
    }
    return std::string_view(s->data(), s->size());
  }

  size_t prefixCount() const noexcept
  {
    if (m_TreeMeta == nullptr) {
      return 0;
    }
    return m_TreeMeta->prefixCount.load(std::memory_order_acquire);
  }

  class SharedReadLock
  {
  public:
    explicit SharedReadLock(const TreeContainer* owner) noexcept : m_Owner(owner)
    {
      if (m_Owner != nullptr) {
        m_Locked = m_Owner->acquireRead(m_Meta, m_Slot);
      }
    }

    ~SharedReadLock() noexcept
    {
      if (m_Locked && m_Owner != nullptr) {
        m_Owner->releaseRead(m_Meta, m_Slot);
      }
    }

    bool retry() const noexcept { return false; }

    SharedReadLock(const SharedReadLock&)            = delete;
    SharedReadLock& operator=(const SharedReadLock&) = delete;

  private:
    const TreeContainer* m_Owner;
    TreeMeta* m_Meta{nullptr};
    uint32_t m_Slot{0};
    bool m_Locked{false};
  };

  class SharedWriteLock
  {
  public:
    explicit SharedWriteLock(TreeContainer* owner, bool refreshIfOutdated = true)
        : m_Owner(owner),
          m_Mutex(owner != nullptr ? owner->m_CrossProcessMutex : nullptr)
    {
      if (m_Owner == nullptr) {
        return;
      }

      bool abandoned = false;
      if (m_Mutex != nullptr) {
        const DWORD waitRes = ::WaitForSingleObject(m_Mutex, INFINITE);
        abandoned           = (waitRes == WAIT_ABANDONED);
        m_OwnsMutex         = (waitRes == WAIT_OBJECT_0 || waitRes == WAIT_ABANDONED);
      }

      if (abandoned && m_Owner->m_TreeMeta != nullptr) {
        m_Owner->m_TreeMeta->writerActive.store(0, std::memory_order_release);
      }

      if (refreshIfOutdated && m_Owner->m_LocalWriterDepth == 0 &&
          m_Owner->isOutdated()) {
        try {
          // Re-entering m_CrossProcessMutex on the same thread is safe on Windows.
          m_Owner->reassign();
        } catch (...) {
          if (m_OwnsMutex && m_Mutex != nullptr) {
            ::ReleaseMutex(m_Mutex);
            m_OwnsMutex = false;
          }
          throw;
        }
      }

      // Latch m_Meta ONLY AFTER reassign() has attached to the latest SHM block.
      m_Meta      = m_Owner->m_TreeMeta;
      m_PrevTid   = m_Owner->m_LocalWriterTid.exchange(::GetCurrentThreadId(),
                                                       std::memory_order_relaxed);
      m_PrevDepth = m_Owner->m_LocalWriterDepth++;

      if (m_Meta != nullptr) {
        if (abandoned) {
          m_Meta->writerActive.store(0, std::memory_order_release);
        }
        if (m_PrevDepth == 0) {
          m_Meta->writerActive.store(1, std::memory_order_seq_cst);
          m_SetWriterActive = true;
          drainReaders(m_Meta);
        }
      }
    }

    void releaseWrite() noexcept
    {
      if (m_SetWriterActive && m_Meta != nullptr) {
        m_Meta->writerActive.store(0, std::memory_order_release);
        m_SetWriterActive = false;
        m_Meta            = nullptr;
      }
    }

    ~SharedWriteLock() noexcept
    {
      releaseWrite();
      if (m_Owner != nullptr) {
        --m_Owner->m_LocalWriterDepth;
        m_Owner->m_LocalWriterTid.store(m_PrevTid, std::memory_order_relaxed);
      }
      if (m_OwnsMutex && m_Mutex != nullptr) {
        ::ReleaseMutex(m_Mutex);
      }
    }

    SharedWriteLock(const SharedWriteLock&)            = delete;
    SharedWriteLock& operator=(const SharedWriteLock&) = delete;

  private:
    TreeContainer* m_Owner;
    HANDLE m_Mutex;
    TreeMeta* m_Meta{nullptr};
    DWORD m_PrevTid{0};
    uint32_t m_PrevDepth{0};
    bool m_OwnsMutex{false};
    bool m_SetWriterActive{false};
  };

  bool acquireRead(TreeMeta*& outMeta, uint32_t& outSlot) const noexcept
  {
    TreeMeta* const meta = m_TreeMeta;
    if (meta == nullptr) {
      return false;
    }
    if (m_LocalWriterTid.load(std::memory_order_relaxed) == ::GetCurrentThreadId()) {
      return false;
    }
    if (threadLocalReadHeld(this)) {
      return false;
    }

    const uint32_t slotIdx = m_ReaderSlot;
    if (slotIdx == kOverflowSlot) {
      // All 64 reader slots are occupied by live PIDs: serialize directly via the
      // cross-process mutex (crash-safe via WAIT_ABANDONED, zero slot aliasing).
      if (m_CrossProcessMutex != nullptr) {
        const DWORD w = ::WaitForSingleObject(m_CrossProcessMutex, INFINITE);
        if (w == WAIT_ABANDONED) {
          meta->writerActive.store(0, std::memory_order_release);
        }
        if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED) {
          threadLocalReadPush(this);
          outMeta = meta;
          outSlot = kOverflowSlot;
          return true;
        }
      }
      return false;
    }

    auto& slot = meta->readerSlots[slotIdx];
    int spins  = 0;
    for (;;) {
      if (meta->writerActive.load(std::memory_order_acquire) != 0) {
        if (spins >= 64 && m_CrossProcessMutex != nullptr) {
          const DWORD w = ::WaitForSingleObject(m_CrossProcessMutex, 0);
          if (w == WAIT_ABANDONED || w == WAIT_OBJECT_0) {
            meta->writerActive.store(0, std::memory_order_release);
            ::ReleaseMutex(m_CrossProcessMutex);
            spins = 0;
            continue;
          }
        }
        backoff(spins);
        continue;
      }

      // Dekker protocol: publish reader before checking writerActive (both seq_cst).
      slot.activeReaders.fetch_add(1, std::memory_order_seq_cst);
      if (meta->writerActive.load(std::memory_order_seq_cst) == 0) {
        threadLocalReadPush(this);
        outMeta = meta;
        outSlot = slotIdx;
        return true;
      }

      slot.activeReaders.fetch_sub(1, std::memory_order_release);
      backoff(spins);
    }
  }

  void releaseRead(TreeMeta* meta, uint32_t slotIdx) const noexcept
  {
    threadLocalReadPop(this);
    if (slotIdx == kOverflowSlot) {
      if (m_CrossProcessMutex != nullptr) {
        ::ReleaseMutex(m_CrossProcessMutex);
      }
      return;
    }
    if (meta != nullptr && slotIdx < kMaxReaderSlots) {
      meta->readerSlots[slotIdx].activeReaders.fetch_sub(1, std::memory_order_release);
    }
  }

  template <typename Fn>
  auto withReadLock(Fn&& fn) const
  {
    SharedReadLock guard(this);
    return fn();
  }

  bool isOutdated() const noexcept
  {
    return m_TreeMeta != nullptr &&
           m_TreeMeta->outdated.load(std::memory_order_acquire) != 0;
  }

  void ensureUpToDate()
  {
    if (isOutdated()) {
      reassign();
    }
  }

  SharedReadLock readLock() const noexcept { return SharedReadLock(this); }

  SharedWriteLock writeLock() { return SharedWriteLock(this); }

  TreeT* operator->() { return get(); }

  TreeT* get()
  {
    // Never unmap/reassign SHM while this thread holds a SharedReadLock
    // referencing the current TreeMeta.
    if (!threadLocalReadHeld(this) && isOutdated()) {
      reassign();
    }
    return m_TreeMeta->tree.get();
  }

  const TreeT* get() const noexcept { return m_TreeMeta->tree.get(); }

  const TreeT* operator->() const noexcept { return get(); }

  std::string shmName() const { return m_SHMName; }

  void clear()
  {
    SharedWriteLock lock(this);
    m_TreeMeta->tree->clear();
    clearPrefixesLocked(m_SHM->get_segment_manager(), m_TreeMeta);
    m_LocalPrefixCache.clear();
  }

  template <typename T>
  typename TreeT::NodePtrT addFile(const fs::path& name, const T& data,
                                   TreeFlags flags = 0, bool overwrite = true)
  {
    for (;;) {
      DecomposablePath dp(name.string());

      try {
        SharedWriteLock lock(this);
        return addNode(m_TreeMeta->tree.get(), dp, data, overwrite, flags, allocator());
      } catch (const bi::bad_alloc&) {
      }

      reassign();
    }
  }

  template <typename T>
  typename TreeT::NodePtrT addDirectory(const fs::path& name, const T& data,
                                        TreeFlags flags = 0, bool overwrite = true)
  {
    for (;;) {
      DecomposablePath dp(name.string());

      try {
        SharedWriteLock lock(this);
        return addNode(m_TreeMeta->tree.get(), dp, data, overwrite,
                       flags | FLAG_DIRECTORY, allocator());
      } catch (const bi::bad_alloc&) {
      }

      reassign();
    }
  }

  template <typename T>
  typename TreeT::NodePtrT tryAddChildLocked(const SharedWriteLock& /*lock*/,
                                             TreeT* parent, uint64_t expectedGen,
                                             std::string_view leafName, const T& data,
                                             TreeFlags flags = 0, bool overwrite = true)
  {
    if (expectedGen != m_LocalGeneration || isOutdated() || parent == nullptr) {
      USVFS_THROW_EXCEPTION(bi::bad_alloc());
    }

    typename TreeT::NodePtrT existing = parent->node(leafName);
    if (!existing) {
      VoidAllocatorT alloc             = allocator();
      TreeT* node                      = createSubNode(alloc, leafName, flags, data);
      typename TreeT::NodePtrT newNode = createSubPtr(m_SHM->get_segment_manager(), node);
      newNode->m_Self                  = TreeT::WeakPtrT(newNode);
      newNode->m_Parent                = parent->m_Self;
      parent->set(newNode);
      return newNode;
    } else if (overwrite) {
      dataAssign(existing->m_Data,
                 createData<typename TreeT::DataT, T>(data, allocator()));
      existing->m_Flags = static_cast<usvfs::shared::TreeFlags>(flags);
      return existing;
    }
    return {};
  }

  template <typename T>
  typename TreeT::NodePtrT tryAddChild(TreeT* parent, uint64_t expectedGen,
                                       std::string_view leafName, const T& data,
                                       TreeFlags flags = 0, bool overwrite = true)
  {
    SharedWriteLock lock(this);
    return tryAddChildLocked(lock, parent, expectedGen, leafName, data, flags,
                             overwrite);
  }

  void grow() { reassign(); }

  void getBuffer(void*& buffer, size_t& bufferSize) const
  {
    buffer     = m_SHM->get_address();
    bufferSize = m_SHM->get_size();
  }

private:
  struct CrossProcessMutexGuard
  {
    HANDLE mutex{nullptr};
    bool owns{false};
    explicit CrossProcessMutexGuard(HANDLE m) noexcept : mutex(m)
    {
      if (mutex != nullptr) {
        const DWORD w = ::WaitForSingleObject(mutex, INFINITE);
        owns          = (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED);
      }
    }
    ~CrossProcessMutexGuard() noexcept
    {
      if (owns && mutex != nullptr) {
        ::ReleaseMutex(mutex);
      }
    }
    CrossProcessMutexGuard(const CrossProcessMutexGuard&)            = delete;
    CrossProcessMutexGuard& operator=(const CrossProcessMutexGuard&) = delete;
  };

  struct ThreadLocalReadStack
  {
    static constexpr size_t kCap = 8;
    const void* entries[kCap]{};
    size_t count{0};
  };

  static ThreadLocalReadStack& threadReadStack() noexcept
  {
    thread_local ThreadLocalReadStack stack{};
    return stack;
  }

  static bool threadLocalReadHeld(const void* owner) noexcept
  {
    const auto& s = threadReadStack();
    for (size_t i = 0; i < s.count; ++i) {
      if (s.entries[i] == owner) {
        return true;
      }
    }
    return false;
  }

  static void threadLocalReadPush(const void* owner) noexcept
  {
    auto& s = threadReadStack();
    if (s.count < ThreadLocalReadStack::kCap) {
      s.entries[s.count++] = owner;
    }
  }

  static void threadLocalReadPop(const void* owner) noexcept
  {
    auto& s = threadReadStack();
    for (size_t i = s.count; i > 0; --i) {
      if (s.entries[i - 1] == owner) {
        s.entries[i - 1] = s.entries[--s.count];
        return;
      }
    }
  }

  static bool isProcessDead(uint32_t pid) noexcept
  {
    if (pid == 0) {
      return true;
    }
    if (pid == ::GetCurrentProcessId()) {
      return false;
    }
    HANDLE hProc = ::OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (hProc == nullptr) {
      return ::GetLastError() == ERROR_INVALID_PARAMETER;
    }
    const DWORD w = ::WaitForSingleObject(hProc, 0);
    ::CloseHandle(hProc);
    return (w == WAIT_OBJECT_0);
  }

  static void backoff(int& spins) noexcept
  {
    if (spins < 16) {
      _mm_pause();
      ++spins;
    } else if (spins < 64) {
      ::SwitchToThread();
      ++spins;
    } else {
      ::Sleep(0);
    }
  }

  static std::optional<std::pair<std::string_view, uint64_t>>
  parseSHMName(std::string_view name) noexcept
  {
    const size_t pos = name.rfind('_');
    if (pos == std::string_view::npos || pos + 1 >= name.size()) {
      return std::nullopt;
    }
    uint64_t count    = 0;
    const char* first = name.data() + pos + 1;
    const char* last  = name.data() + name.size();
    auto [ptr, ec]    = std::from_chars(first, last, count);
    if (ec != std::errc() || ptr != last) {
      return std::nullopt;
    }
    return std::make_pair(name.substr(0, pos + 1), count);
  }

  static std::wstring makeWriterMutexName(const std::string& shmName)
  {
    std::string_view base = shmName;
    if (auto parsed = parseSHMName(shmName)) {
      base = parsed->first;
    }
    std::wstring name = L"Local\\usvfs_tree_mutex_";
    name.reserve(name.size() + base.size());
    for (unsigned char c : base) {
      name.push_back((c == '\\' || c == '/') ? L'_' : static_cast<wchar_t>(c));
    }
    return name;
  }

  // Cache-line-padded per-process reader slot. Layout identical across x86 and x64.
  struct ReaderSlot
  {
    std::atomic<uint32_t> pid{0};
    std::atomic<uint32_t> activeReaders{0};
    uint32_t _pad[14]{};
  };
  static_assert(sizeof(ReaderSlot) == 64, "ReaderSlot must be 64 bytes on x86/x64");

  // Layout kept identical across x86 and x64 builds.
  struct TreeMeta
  {
    TreeMeta(const typename TreeT::DataT& data, SegmentManagerT* segmentManager)
        : tree(segmentManager->construct<TreeT>(bi::anonymous_instance)(
              "", true, TreeT::NodePtrT(), data, VoidAllocatorT(segmentManager))),
          prefixChunks(
              segmentManager->construct<PrefixChunkTable>(bi::anonymous_instance)()),
          referenceCount(0),
          outdated(0),
          writerActive(0),
          prefixCount(0),
          prefixEpoch(0)
    {}

    OffsetPtrT<TreeT> tree;
    OffsetPtrT<PrefixChunkTable> prefixChunks;
    std::atomic<int32_t> referenceCount;
    std::atomic<uint32_t> outdated;
    std::atomic<uint32_t> writerActive;
    std::atomic<uint32_t> prefixCount;
    std::atomic<uint32_t> prefixEpoch;
    uint32_t _headerPad[7]{};
    ReaderSlot readerSlots[kMaxReaderSlots];
  };

  // bi::offset_ptr<T, int32_t, uint64_t> is 8 bytes on both x86 and x64.
  static_assert(sizeof(OffsetPtrT<TreeT>) == 8, "OffsetPtrT must be 8 bytes on x86/x64");
  static_assert(sizeof(OffsetPtrT<PrefixChunkTable>) == 8,
                "OffsetPtrT<PrefixChunkTable> must be 8 bytes on x86/x64");
  static_assert(std::atomic<int32_t>::is_always_lock_free &&
                    sizeof(std::atomic<int32_t>) == 4,
                "referenceCount must be lock-free 4-byte integer");
  static_assert(std::atomic<uint32_t>::is_always_lock_free &&
                    sizeof(std::atomic<uint32_t>) == 4,
                "TreeMeta atomics must be lock-free 4-byte integers");
  static_assert(sizeof(TreeMeta) == 64 + kMaxReaderSlots * 64,
                "TreeMeta must have identical layout across x86/x64");

  static void drainReaders(TreeMeta* meta) noexcept
  {
    if (meta == nullptr) {
      return;
    }
    for (uint32_t i = 0; i < kMaxReaderSlots; ++i) {
      auto& slot = meta->readerSlots[i];
      int spins  = 0;
      while (slot.activeReaders.load(std::memory_order_acquire) != 0) {
        if (spins >= 64) {
          const uint32_t pid = slot.pid.load(std::memory_order_acquire);
          if (isProcessDead(pid)) {
            slot.activeReaders.store(0, std::memory_order_release);
            slot.pid.store(0, std::memory_order_release);
            break;
          }
        }
        backoff(spins);
      }
    }
  }

  static std::pair<uint32_t, bool> claimReaderSlot(TreeMeta* meta) noexcept
  {
    const uint32_t myPid = ::GetCurrentProcessId();
    for (uint32_t i = 0; i < kMaxReaderSlots; ++i) {
      if (meta->readerSlots[i].pid.load(std::memory_order_relaxed) == 0) {
        meta->readerSlots[i].activeReaders.store(0, std::memory_order_relaxed);
        meta->readerSlots[i].pid.store(myPid, std::memory_order_release);
        return {i, false};
      }
    }
    for (uint32_t i = 0; i < kMaxReaderSlots; ++i) {
      const uint32_t pid = meta->readerSlots[i].pid.load(std::memory_order_acquire);
      if (isProcessDead(pid)) {
        meta->readerSlots[i].activeReaders.store(0, std::memory_order_relaxed);
        meta->readerSlots[i].pid.store(myPid, std::memory_order_release);
        return {i, false};
      }
    }
    // Sentinel overflow slot: reader serializes directly on m_CrossProcessMutex
    // rather than aliasing another live PID's slot.
    return {kOverflowSlot, true};
  }

  static void releaseReaderSlot(TreeMeta* meta, uint32_t slotIdx,
                                bool sharedSlot) noexcept
  {
    if (meta != nullptr && !sharedSlot && slotIdx < kMaxReaderSlots) {
      if (meta->readerSlots[slotIdx].activeReaders.load(std::memory_order_acquire) == 0) {
        meta->readerSlots[slotIdx].pid.store(0, std::memory_order_release);
      }
    }
  }

  std::string m_SHMName;
  std::shared_ptr<SharedMemoryT> m_SHM;
  TreeMeta* m_TreeMeta;
  HANDLE m_CrossProcessMutex{nullptr};
  uint64_t m_LocalGeneration{0};
  uint32_t m_ReaderSlot{0};
  bool m_SharedSlot{false};
  mutable std::atomic<DWORD> m_LocalWriterTid{0};
  uint32_t m_LocalWriterDepth{0};
  struct StringViewHash
  {
    using is_transparent = void;

    size_t operator()(std::string_view sv) const noexcept
    {
      if constexpr (sizeof(size_t) >= 8) {
        size_t h = 14695981039346656037ULL;
        for (unsigned char ch : sv) {
          h ^= static_cast<size_t>(ch);
          h *= 1099511628211ULL;
        }
        return h;
      } else {
        size_t h = 2166136261U;
        for (unsigned char ch : sv) {
          h ^= static_cast<size_t>(ch);
          h *= 16777619U;
        }
        return h;
      }
    }
  };

  struct StringViewEqual
  {
    using is_transparent = void;

    bool operator()(std::string_view a, std::string_view b) const noexcept
    {
      return a == b;
    }
  };

  std::unordered_map<std::string, uint32_t, StringViewHash, StringViewEqual>
      m_LocalPrefixCache;
  uint64_t m_PrefixCacheGen{std::numeric_limits<uint64_t>::max()};
  uint32_t m_PrefixCacheEpoch{0};

  static void clearPrefixesLocked(SegmentManagerT* segMgr, TreeMeta* meta) noexcept
  {
    if (meta == nullptr || meta->prefixChunks == nullptr) {
      return;
    }
    const uint32_t count    = meta->prefixCount.load(std::memory_order_relaxed);
    PrefixChunkTable* table = meta->prefixChunks.get();
    for (uint32_t i = 0; i < count; ++i) {
      PrefixChunk* chunk = table->chunks[i / kPrefixChunkSize].get();
      if (chunk != nullptr) {
        OffsetPtrT<StringT>& slot = chunk->slots[i % kPrefixChunkSize];
        if (slot != nullptr) {
          segMgr->destroy_ptr(slot.get());
          slot = nullptr;
        }
      }
    }
    meta->prefixCount.store(0, std::memory_order_release);
    meta->prefixEpoch.fetch_add(1, std::memory_order_release);
  }

  static void destroyPrefixes(SegmentManagerT* segMgr, TreeMeta* meta) noexcept
  {
    if (meta == nullptr || meta->prefixChunks == nullptr) {
      return;
    }
    clearPrefixesLocked(segMgr, meta);
    PrefixChunkTable* table = meta->prefixChunks.get();
    for (uint32_t c = 0; c < kMaxPrefixChunks; ++c) {
      if (table->chunks[c] != nullptr) {
        segMgr->destroy_ptr(table->chunks[c].get());
        table->chunks[c] = nullptr;
      }
    }
    segMgr->destroy_ptr(table);
    meta->prefixChunks = nullptr;
  }

  typename TreeT::DataT createEmpty(SegmentManagerT* segMgr)
  {
    return createDataEmpty<typename TreeT::DataT>(VoidAllocatorT(segMgr));
  }

  template <typename T>
  TreeT* createSubNode(const VoidAllocatorT& alloc, std::string_view name,
                       unsigned long flags, const T& data)
  {
    auto* manager = alloc.get_segment_manager();

    return manager->construct<TreeT>(bi::anonymous_instance)(
        name, flags, TreeT::NodePtrT(),
        createData<typename TreeT::DataT, T>(data, alloc), manager);
  }

  typename TreeT::NodePtrT createSubPtr(SegmentManagerT* manager, TreeT* subNode)
  {
    return TreeT::NodePtrT(subNode, VoidAllocatorT(manager), TreeT::DeleterT(manager));
  }

  template <typename T>
  typename TreeT::NodePtrT addNode(TreeT* base, DecomposablePath& path, const T& data,
                                   bool overwrite, unsigned int flags,
                                   const VoidAllocatorT& alloc)
  {
    SegmentManagerT* segMgr = alloc.get_segment_manager();
    if (!path.peekNext()) {
      typename TreeT::NodePtrT newNode = base->node(path.current());

      if (!newNode) {
        TreeT* node       = createSubNode(alloc, path.current(), flags, data);
        newNode           = createSubPtr(segMgr, node);
        newNode->m_Self   = TreeT::WeakPtrT(newNode);
        newNode->m_Parent = base->m_Self;
        base->set(newNode);
        return newNode;
      } else if (overwrite) {
        dataAssign(newNode->m_Data,
                   createData<typename TreeT::DataT, T>(data, alloc));
        newNode->m_Flags = static_cast<usvfs::shared::TreeFlags>(flags);
        return newNode;
      } else {
        return {};
      }
    } else {
      typename TreeT::NodePtrT child = base->node(path.current());

      if (!child) {
        child = createSubPtr(segMgr, createSubNode(alloc, path.current(),
                                                   FLAG_DIRECTORY | FLAG_DUMMY,
                                                   createEmpty(segMgr)));
        child->m_Self   = TreeT::WeakPtrT(child);
        child->m_Parent = base->m_Self;
        base->set(child);
      }

      path.next();

      return addNode(child.get().get(), path, data, overwrite, flags, alloc);
    }
  }

  void copyTree(SegmentManagerT* dstMgr, TreeT* destination, const TreeT* reference)
  {
    VoidAllocatorT dstAlloc(dstMgr);
    destination->m_Flags = reference->m_Flags;
    dataAssign(destination->m_Data, reference->m_Data);
    destination->m_Name.assign(reference->m_Name.c_str());

    reference->forEachChild([&](const typename TreeT::NodePtrT& srcChild) {
      TreeT* newNode = createSubNode(dstAlloc, "", true, createEmpty(dstMgr));
      typename TreeT::NodePtrT newNodePtr = createSubPtr(dstMgr, newNode);

      newNode->m_Self = newNodePtr;

      copyTree(dstMgr, newNode, srcChild.get().get());
      destination->setHintEnd(newNodePtr);
      newNode->m_Parent = destination->m_Self;
    });
  }

  static void copyPrefixes(SegmentManagerT* dstMgr, TreeMeta* dstMeta,
                           const TreeMeta* srcMeta)
  {
    if (srcMeta == nullptr || srcMeta->prefixChunks == nullptr ||
        dstMeta->prefixChunks == nullptr) {
      return;
    }
    const uint32_t count = srcMeta->prefixCount.load(std::memory_order_acquire);
    const PrefixChunkTable* srcTable = srcMeta->prefixChunks.get();
    PrefixChunkTable* dstTable       = dstMeta->prefixChunks.get();

    for (uint32_t i = 0; i < count; ++i) {
      const uint32_t chunkIdx   = i / kPrefixChunkSize;
      const uint32_t slotIdx    = i % kPrefixChunkSize;
      const PrefixChunk* sChunk = srcTable->chunks[chunkIdx].get();
      const StringT* srcStr     = sChunk != nullptr ? sChunk->slots[slotIdx].get() : nullptr;
      if (srcStr != nullptr) {
        if (dstTable->chunks[chunkIdx] == nullptr) {
          dstTable->chunks[chunkIdx] =
              dstMgr->construct<PrefixChunk>(bi::anonymous_instance)();
        }
        StringT* dstStr = dstMgr->construct<StringT>(bi::anonymous_instance)(
            srcStr->data(), srcStr->size(), CharAllocatorT(dstMgr));
        dstTable->chunks[chunkIdx]->slots[slotIdx] = dstStr;
      }
    }
    dstMeta->prefixCount.store(count, std::memory_order_release);
    dstMeta->prefixEpoch.store(srcMeta->prefixEpoch.load(std::memory_order_acquire),
                               std::memory_order_release);
  }

  int increaseRefCount(TreeMeta* treeMeta)
  {
    return treeMeta->referenceCount.fetch_add(1, std::memory_order_acq_rel) + 1;
  }

  int decreaseRefCount(TreeMeta* treeMeta)
  {
    return treeMeta->referenceCount.fetch_sub(1, std::memory_order_acq_rel) - 1;
  }

  std::optional<std::string> createOrOpen(const std::string& SHMName, size_t size)
  {
    CrossProcessMutexGuard mutexGuard(m_CrossProcessMutex);
    SharedMemoryT* newSHM = openSHM(SHMName);

    if (newSHM) {
      spdlog::get("usvfs")->info("{} opened in process {}", SHMName,
                                 ::GetCurrentProcessId());
    } else {
      newSHM = createSHM(SHMName, size);

      if (newSHM) {
        spdlog::get("usvfs")->info("{} created in process {}", SHMName,
                                   ::GetCurrentProcessId());
      }
    }

    if (!newSHM) {
      spdlog::get("usvfs")->error("failed to create or open {} in process {}", SHMName,
                                  ::GetCurrentProcessId());
      throw std::exception("no shm instance");
    }

    return activateSHM(newSHM, SHMName);
  }

  SharedMemoryT* createSHM(const std::string& SHMName, size_t size)
  {
    // TreeMeta is 64 + 64*64 = 4,160 B; 32 KiB leaves headroom for root node,
    // prefix chunk table, and initial entries while preserving resize tests.
    constexpr size_t kMinSHMSize = 32 * 1024;
    const size_t effectiveSize   = (std::max)(size, kMinSHMSize);
    try {
      return new SharedMemoryT(bi::create_only, SHMName.c_str(),
                               static_cast<unsigned int>(effectiveSize));
    } catch (const bi::interprocess_exception&) {
    }
    return nullptr;
  }

  SharedMemoryT* openSHM(const std::string& SHMName)
  {
    try {
      return new SharedMemoryT(bi::open_only, SHMName.c_str());
    } catch (const bi::interprocess_exception&) {
    }
    return nullptr;
  }

  // Exception-safe SHM activation: builds/copies entirely inside local `newSHM`
  // and commits `m_SHM` / `m_TreeMeta` / `m_SHMName` only after everything succeeds.
  std::optional<std::string> activateSHM(SharedMemoryT* shm, const std::string& SHMName,
                                         bool markOldOutdated = false)
  {
    // Hold full SharedWriteLock (draining oldMeta readers) when copying/retiring
    // oldMeta; otherwise hold only the cross-process mutex so attaching to a newer
    // block never races with its creator or blocks unrelated readers on oldMeta.
    std::optional<SharedWriteLock> writerLock;
    std::optional<CrossProcessMutexGuard> mutexGuard;
    if (markOldOutdated) {
      writerLock.emplace(this, /*refreshIfOutdated=*/false);
    } else {
      mutexGuard.emplace(m_CrossProcessMutex);
    }

    std::shared_ptr<SharedMemoryT> newSHM(shm);
    SegmentManagerT* newMgr = newSHM->get_segment_manager();
    std::pair<TreeMeta*, SharedMemoryT::size_type> res = newSHM->find<TreeMeta>("Meta");

    TreeMeta* oldMeta                     = m_TreeMeta;
    std::shared_ptr<SharedMemoryT> oldSHM = m_SHM;

    if (res.first == nullptr) {
      res.first = newSHM->construct<TreeMeta>("Meta")(createEmpty(newMgr), newMgr);
      if (res.first == nullptr) {
        USVFS_THROW_EXCEPTION(bi::bad_alloc());
      }
      if (oldMeta != nullptr) {
        copyPrefixes(newMgr, res.first, oldMeta);
        copyTree(newMgr, res.first->tree.get(), oldMeta->tree.get());
      }
    }

    increaseRefCount(res.first);
    const auto [newSlot, newSharedSlot] = claimReaderSlot(res.first);

    // Everything succeeded; now publish outdated on oldMeta and commit members.
    if (markOldOutdated && oldMeta != nullptr) {
      oldMeta->outdated.store(1, std::memory_order_release);
    }

    if (writerLock) {
      writerLock->releaseWrite();
    }

    releaseReaderSlot(oldMeta, m_ReaderSlot, m_SharedSlot);

    std::optional<std::string> deadSHMName;
    if (oldSHM.get() != nullptr) {
      const bool lastUser = unassign(oldSHM, oldMeta);
      if (lastUser) {
        deadSHMName = m_SHMName;
      }
    }

    m_SHM        = std::move(newSHM);
    m_TreeMeta   = res.first;
    m_SHMName    = SHMName;
    m_ReaderSlot = newSlot;
    m_SharedSlot = newSharedSlot;
    ++m_LocalGeneration;
    m_LocalPrefixCache.clear();
    m_PrefixCacheGen = m_LocalGeneration;
    m_PrefixCacheEpoch =
        m_TreeMeta->prefixEpoch.load(std::memory_order_acquire);

    return deadSHMName;
  }

  static std::string followupName(const std::string& currentName)
  {
    const auto parsed = parseSHMName(currentName);
    if (!parsed) {
      USVFS_THROW_EXCEPTION(usage_error() << ex_msg("shared memory name invalid"));
    }

    std::string result;
    result.reserve(parsed->first.size() + 20);
    result.append(parsed->first);
    result.append(std::to_string(parsed->second + 1));
    return result;
  }

  bool unassign(const std::shared_ptr<SharedMemoryT>& shm, TreeMeta* tree)
  {
    if (tree == nullptr) {
      return true;
    }

    if (decreaseRefCount(tree) == 0) {
      if constexpr (!HasTrivialShmTeardown<typename TreeT::DataT>::value) {
        SegmentManagerT* segMgr = shm->get_segment_manager();
        destroyPrefixes(segMgr, tree);
        segMgr->destroy_ptr(tree);
      }
      // O(1) teardown: OS unmaps/reclaims the entire SHM segment directly.
      return true;
    }
    return false;
  }

  void reassign()
  {
    std::vector<std::string> deadSHMNames;
    {
      // Serialize block creation/discovery across processes so no reader can
      // open a newly created SHM block before its creator initializes "Meta".
      CrossProcessMutexGuard mutexGuard(m_CrossProcessMutex);
      bool attached = false;

      if (isOutdated()) {
        spdlog::get("usvfs")->info("tree {0} is outdated, looking for another one",
                                   m_SHMName);
        attached = findNewerBlock(deadSHMNames);
      } else {
        spdlog::get("usvfs")->info(
            "ran out of memory in tree {0}, will create another one", m_SHMName);
      }

      if (!attached) {
        createNewBlock(deadSHMNames);
      }
    }

    for (const std::string& name : deadSHMNames) {
      spdlog::get("usvfs")->info("destroying {0}", name);
      bi::shared_memory_object::remove(name.c_str());
    }
  }

  bool findNewerBlock(std::vector<std::string>& deadSHMNames)
  {
    constexpr int Tries = 100;

    std::string nextName = m_SHMName;
    for (int i = 0; i < Tries; ++i) {
      nextName = followupName(nextName);
      spdlog::get("usvfs")->info("opening {0}", nextName);

      SharedMemoryT* shm = openSHM(nextName);
      if (!shm) {
        spdlog::get("usvfs")->info("{0} doesn't exist", nextName);
        continue;
      }

      spdlog::get("usvfs")->info("{0} exists, activating", nextName);
      const auto deadSHMName = activateSHM(shm, nextName);
      if (deadSHMName) {
        spdlog::get("usvfs")->info("will destroy {0}", *deadSHMName);
        deadSHMNames.push_back(*deadSHMName);
      }

      if (isOutdated()) {
        spdlog::get("usvfs")->info("{0} is also outdated", nextName);
      } else {
        spdlog::get("usvfs")->info("{0} not outdated, taking it, size now {1}",
                                   nextName, byte_string(m_SHM->get_size()));
        return true;
      }
    }

    spdlog::get("usvfs")->error(
        "found no existing tree above {0}, will create a new one", m_SHMName);
    return false;
  }

  void createNewBlock(std::vector<std::string>& deadSHMNames)
  {
    const std::string nextName = followupName(m_SHMName);
    spdlog::get("usvfs")->info("creating {0}", nextName);

    SharedMemoryT* shm = createSHM(nextName, m_SHM->get_size() * 2);
    if (!shm) {
      if (findNewerBlock(deadSHMNames)) {
        return;
      }
      spdlog::get("usvfs")->error("failed to create {0}", nextName);
      throw std::exception("cannot create block");
    }

    spdlog::get("usvfs")->info("{0} created, activating", nextName);
    const auto deadSHMName = activateSHM(shm, nextName, true);
    if (deadSHMName) {
      spdlog::get("usvfs")->info("will destroy {0}", *deadSHMName);
      deadSHMNames.push_back(*deadSHMName);
    }

    spdlog::get("usvfs")->info("tree {0} size now {1}", m_SHMName,
                               byte_string(m_SHM->get_size()));
  }
};

}  // namespace usvfs::shared
