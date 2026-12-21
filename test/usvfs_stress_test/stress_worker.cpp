#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <spdlog/sinks/null_sink.h>
#include <spdlog/spdlog.h>

#include <directory_tree.h>
#include <shmlogger.h>
#include <tree_container.h>
#include <windows_sane.h>

namespace ush = usvfs::shared;

// Minimal integer TreeContainer specializations for the WAIT_ABANDONED crash test.
template <>
struct ush::SHMDataCreator<int, int>
{
  static int create(int source, const VoidAllocatorT&) { return source; }
};

template <>
inline int ush::createDataEmpty<int>(const VoidAllocatorT&)
{
  return 0;
}

template <>
inline void ush::dataAssign<int>(int& destination, const int& source)
{
  destination = source;
}

namespace
{

using IntTree      = ush::DirectoryTree<int>;
using IntContainer = ush::TreeContainer<IntTree>;

std::wstring getArgValue(int argc, wchar_t** argv, std::wstring_view prefix)
{
  for (int i = 1; i < argc; ++i) {
    std::wstring_view arg(argv[i]);
    if (arg.starts_with(prefix)) {
      return std::wstring(arg.substr(prefix.size()));
    }
  }
  return {};
}

std::string wideToAscii(std::wstring_view ws)
{
  std::string out;
  out.reserve(ws.size());
  for (wchar_t ch : ws) {
    out.push_back(static_cast<char>(ch));
  }
  return out;
}

int runHoldLockMode(const std::wstring& shmName, const std::wstring& eventName)
{
  if (spdlog::get("usvfs") == nullptr) {
    spdlog::create<spdlog::sinks::null_sink_mt>("usvfs");
  }

  HANDLE hReady = ::OpenEventW(EVENT_MODIFY_STATE, FALSE, eventName.c_str());
  if (hReady == nullptr) {
    return 10;
  }

  IntContainer tree(wideToAscii(shmName), 64 * 1024);
  // Acquire the cross-process writer mutex and leave TreeMeta::writerActive set
  // to 1, then wait to be killed via TerminateProcess() by the parent test.
  auto writeLock = tree.writeLock();
  ::SetEvent(hReady);
  ::Sleep(30000);
  return 0;
}

int runHoldReadLockMode(const std::wstring& shmName, const std::wstring& eventName)
{
  if (spdlog::get("usvfs") == nullptr) {
    spdlog::create<spdlog::sinks::null_sink_mt>("usvfs");
  }

  HANDLE hReady = ::OpenEventW(EVENT_MODIFY_STATE, FALSE, eventName.c_str());
  if (hReady == nullptr) {
    return 11;
  }

  IntContainer tree(wideToAscii(shmName), 64 * 1024);
  // Acquire a reader slot and wait to be killed via TerminateProcess() so the
  // parent test can verify dead-PID reader-slot reclamation.
  auto readLock = tree.readLock();
  ::SetEvent(hReady);
  ::Sleep(30000);
  return 0;
}

void writeAll(HANDLE h, const char* data, DWORD len)
{
  DWORD written = 0;
  ::WriteFile(h, data, len, &written, nullptr);
}

int runStormMode(const std::wstring& mountDir)
{
  std::atomic<int> failures{0};
  std::atomic<int> opsDone{0};

  // Prebuild the 500 virtual file paths (20 mods x 25 files).
  std::vector<std::wstring> files;
  files.reserve(500);
  for (int m = 0; m < 20; ++m) {
    for (int f = 0; f < 25; ++f) {
      wchar_t name[64]{};
      swprintf_s(name, L"\\m%02d_f%02d.txt", m, f);
      files.push_back(mountDir + name);
    }
  }

  std::vector<std::thread> threads;
  threads.reserve(16);

  // 12 reader threads hammering CreateFileW, GetFileAttributesW, FindFirstFileExW,
  // and GetFinalPathNameByHandleW concurrently.
  for (int t = 0; t < 12; ++t) {
    threads.emplace_back([&, t]() {
      const std::wstring wildcard = mountDir + L"\\*";
      wchar_t finalBuf[MAX_PATH * 2]{};
      for (int i = 0; i < 85; ++i) {
        const std::wstring& path = files[(t * 37 + i * 13) % files.size()];

        const DWORD attr = ::GetFileAttributesW(path.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES) {
          HANDLE h =
              ::CreateFileW(path.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
          if (h != INVALID_HANDLE_VALUE) {
            ::GetFinalPathNameByHandleW(h, finalBuf, _countof(finalBuf),
                                        FILE_NAME_NORMALIZED);
            ::CloseHandle(h);
          }
        }

        if ((i % 10) == 0) {
          WIN32_FIND_DATAW fd{};
          HANDLE hFind = ::FindFirstFileExW(wildcard.c_str(), FindExInfoBasic, &fd,
                                            FindExSearchNameMatch, nullptr, 0);
          if (hFind != INVALID_HANDLE_VALUE) {
            int seen = 0;
            while (::FindNextFileW(hFind, &fd) && ++seen < 64) {
            }
            ::FindClose(hFind);
          }
        }

        opsDone.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }

  // 4 writer threads creating, overwriting, renaming (MoveFileExW &
  // SetFileInformationByHandle(FileRenameInfo)), and deleting/un-deleting via
  // SetFileInformationByHandle(FileDispositionInfo).
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&, t]() {
      for (int i = 0; i < 140; ++i) {
        wchar_t leaf1[64]{};
        wchar_t leaf2[64]{};
        swprintf_s(leaf1, L"\\w%d_%03d.tmp", t, i);
        swprintf_s(leaf2, L"\\w%d_%03d_r.tmp", t, i);
        const std::wstring p1 = mountDir + leaf1;
        const std::wstring p2 = mountDir + leaf2;

        HANDLE h =
            ::CreateFileW(p1.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
          std::fwprintf(stderr, L"[storm] CreateFileW(%ls) failed err=%lu\n",
                        p1.c_str(), ::GetLastError());
          failures.fetch_add(1, std::memory_order_relaxed);
          continue;
        }
        writeAll(h, "stress", 6);

        if ((i % 2) == 0) {
          // Rename via FileRenameInfo on open handle (include trailing NUL).
          const size_t nameBytes = p2.size() * sizeof(WCHAR);
          std::vector<uint8_t> buf(
              offsetof(FILE_RENAME_INFO, FileName) + nameBytes + sizeof(WCHAR), 0);
          auto* ri            = reinterpret_cast<FILE_RENAME_INFO*>(buf.data());
          ri->ReplaceIfExists = TRUE;
          ri->RootDirectory   = nullptr;
          ri->FileNameLength  = static_cast<DWORD>(nameBytes);
          std::memcpy(ri->FileName, p2.data(), nameBytes);
          if (!::SetFileInformationByHandle(h, FileRenameInfo, ri,
                                            static_cast<DWORD>(buf.size()))) {
            std::fwprintf(stderr,
                          L"[storm] FileRenameInfo(%ls -> %ls) failed err=%lu\n",
                          p1.c_str(), p2.c_str(), ::GetLastError());
            failures.fetch_add(1, std::memory_order_relaxed);
          }

          // Test delete -> un-delete cancellation before close.
          FILE_DISPOSITION_INFO disp{};
          disp.DeleteFile = TRUE;
          if (!::SetFileInformationByHandle(h, FileDispositionInfo, &disp,
                                            sizeof(disp))) {
            std::fwprintf(stderr, L"[storm] FileDispositionInfo(1) failed err=%lu\n",
                          ::GetLastError());
            failures.fetch_add(1, std::memory_order_relaxed);
          }
          disp.DeleteFile = FALSE;
          if (!::SetFileInformationByHandle(h, FileDispositionInfo, &disp,
                                            sizeof(disp))) {
            std::fwprintf(stderr, L"[storm] FileDispositionInfo(0) failed err=%lu\n",
                          ::GetLastError());
            failures.fetch_add(1, std::memory_order_relaxed);
          }
          disp.DeleteFile = TRUE;
          if (!::SetFileInformationByHandle(h, FileDispositionInfo, &disp,
                                            sizeof(disp))) {
            std::fwprintf(stderr, L"[storm] FileDispositionInfo(1b) failed err=%lu\n",
                          ::GetLastError());
            failures.fetch_add(1, std::memory_order_relaxed);
          }
          ::CloseHandle(h);
          if (::GetFileAttributesW(p2.c_str()) != INVALID_FILE_ATTRIBUTES) {
            std::fwprintf(stderr, L"[storm] p2 still exists after disp close: %ls\n",
                          p2.c_str());
            failures.fetch_add(1, std::memory_order_relaxed);
          }
        } else {
          ::CloseHandle(h);
          if (!::MoveFileExW(p1.c_str(), p2.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            std::fwprintf(stderr, L"[storm] MoveFileExW(%ls -> %ls) failed err=%lu\n",
                          p1.c_str(), p2.c_str(), ::GetLastError());
            failures.fetch_add(1, std::memory_order_relaxed);
          }
          if (!::DeleteFileW(p2.c_str())) {
            std::fwprintf(stderr, L"[storm] DeleteFileW(%ls) failed err=%lu\n",
                          p2.c_str(), ::GetLastError());
            failures.fetch_add(1, std::memory_order_relaxed);
          }
          if (::GetFileAttributesW(p2.c_str()) != INVALID_FILE_ATTRIBUTES) {
            std::fwprintf(stderr, L"[storm] p2 still exists after DeleteFileW: %ls\n",
                          p2.c_str());
            failures.fetch_add(1, std::memory_order_relaxed);
          }
        }

        opsDone.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }

  for (auto& th : threads) {
    th.join();
  }

  return (failures.load() == 0 && opsDone.load() >= 1500) ? 0 : 20;
}

int runShmGrowReaderMode(const std::wstring& shmName,
                         const std::wstring& readyEventName,
                         const std::wstring& stopEventName)
{
  if (spdlog::get("usvfs") == nullptr) {
    spdlog::create<spdlog::sinks::null_sink_mt>("usvfs");
  }

  HANDLE hReady = ::OpenEventW(EVENT_MODIFY_STATE, FALSE, readyEventName.c_str());
  HANDLE hStop  = ::OpenEventW(SYNCHRONIZE, FALSE, stopEventName.c_str());
  if (hReady == nullptr || hStop == nullptr) {
    if (hReady)
      ::CloseHandle(hReady);
    if (hStop)
      ::CloseHandle(hStop);
    return 30;
  }

  IntContainer tree(wideToAscii(shmName), 64 * 1024);
  SRWLOCK treeLock = SRWLOCK_INIT;

  std::vector<std::thread> readers;
  readers.reserve(8);
  std::atomic<uint64_t> seenHits{0};
  std::atomic<int> badValues{0};
  std::atomic<int> startedReaders{0};

  for (int t = 0; t < 8; ++t) {
    readers.emplace_back([&, t]() {
      if (startedReaders.fetch_add(1, std::memory_order_acq_rel) == 7) {
        ::SetEvent(hReady);
      }
      int idx = t * 17;
      char pathBuf[64]{};
      while (::WaitForSingleObject(hStop, 0) == WAIT_TIMEOUT) {
        const int key = idx % 3200;
        std::snprintf(pathBuf, sizeof(pathBuf), R"(C:\grow\g_%04d.txt)", key);
        const std::string_view keyPath(pathBuf);

        // Mirror HookContext::readAccess(): check isOutdated() under shared lock,
        // upgrade to exclusive lock only when reassigning to a newer SHM block.
        struct SharedGuard
        {
          SRWLOCK* l;
          bool held{true};
          explicit SharedGuard(SRWLOCK* lock) : l(lock) { ::AcquireSRWLockShared(l); }
          void release()
          {
            if (held) {
              ::ReleaseSRWLockShared(l);
              held = false;
            }
          }
          ~SharedGuard() { release(); }
        };
        struct ExclusiveGuard
        {
          SRWLOCK* l;
          explicit ExclusiveGuard(SRWLOCK* lock) : l(lock)
          {
            ::AcquireSRWLockExclusive(l);
          }
          ~ExclusiveGuard() { ::ReleaseSRWLockExclusive(l); }
        };
        try {
          {
            SharedGuard sg(&treeLock);
            if (tree.isOutdated()) {
              sg.release();
              ExclusiveGuard eg(&treeLock);
              tree.ensureUpToDate();
            }
          }
          int foundVal = -1;
          {
            SharedGuard sg(&treeLock);
            const IntContainer& constTree = tree;
            constTree.withReadLock([&]() {
              foundVal         = -1;
              const auto* node = constTree->findNodeRaw(keyPath);
              if (node != nullptr) {
                foundVal = node->data();
              }
            });
          }

          if (foundVal >= 0) {
            if (foundVal != key) {
              badValues.fetch_add(1, std::memory_order_relaxed);
            } else {
              seenHits.fetch_add(1, std::memory_order_relaxed);
            }
          }
        } catch (const std::exception& e) {
          std::fprintf(stderr, "[shm_grow_reader] thread %d exception: %s\n", t,
                       e.what());
          std::fflush(stderr);
          badValues.fetch_add(1, std::memory_order_relaxed);
          break;
        }
        ++idx;
      }
    });
  }

  for (auto& th : readers) {
    th.join();
  }
  ::CloseHandle(hReady);
  ::CloseHandle(hStop);

  ::AcquireSRWLockExclusive(&treeLock);
  tree.ensureUpToDate();
  int tailVal = -1;
  tree.withReadLock([&]() {
    tailVal          = -1;
    const auto* node = tree->findNodeRaw(R"(C:\grow\g_3199.txt)");
    if (node != nullptr) {
      tailVal = node->data();
    }
  });
  ::ReleaseSRWLockExclusive(&treeLock);

  return (badValues.load() == 0 && seenHits.load() > 0 && tailVal == 3199) ? 0 : 31;
}

int runHoldLogMutexMode(const std::wstring& shmName, const std::wstring& eventName)
{
  HANDLE hReady = ::OpenEventW(EVENT_MODIFY_STATE, FALSE, eventName.c_str());
  if (hReady == nullptr) {
    return 40;
  }

  const std::wstring mutexName = L"Local\\usvfs_log_mutex_" + shmName;
  HANDLE hMutex =
      ::OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, mutexName.c_str());
  if (hMutex == nullptr) {
    ::CloseHandle(hReady);
    return 41;
  }

  const DWORD wr = ::WaitForSingleObject(hMutex, 5000);
  if (wr != WAIT_OBJECT_0 && wr != WAIT_ABANDONED) {
    ::CloseHandle(hMutex);
    ::CloseHandle(hReady);
    return 42;
  }

  const std::wstring mappingName = L"Local\\usvfs_log_shm_" + shmName;
  HANDLE hMap = ::OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, mappingName.c_str());
  if (hMap != nullptr) {
    auto* ring = static_cast<usvfs::detail::ShmLogRingBuffer*>(::MapViewOfFile(
        hMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(usvfs::detail::ShmLogRingBuffer)));
    if (ring != nullptr) {
      ring->header.head  = 999999u;
      ring->header.count = 999999u;
      ::UnmapViewOfFile(ring);
    }
    ::CloseHandle(hMap);
  }

  ::SetEvent(hReady);
  ::Sleep(30000);
  ::ReleaseMutex(hMutex);
  ::CloseHandle(hMutex);
  ::CloseHandle(hReady);
  return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
  const std::wstring mode = getArgValue(argc, argv, L"--mode=");
  if (mode == L"hold-lock") {
    return runHoldLockMode(getArgValue(argc, argv, L"--shm="),
                           getArgValue(argc, argv, L"--event="));
  }
  if (mode == L"hold-read-lock") {
    return runHoldReadLockMode(getArgValue(argc, argv, L"--shm="),
                               getArgValue(argc, argv, L"--event="));
  }
  if (mode == L"hold-log-mutex") {
    return runHoldLogMutexMode(getArgValue(argc, argv, L"--shm="),
                               getArgValue(argc, argv, L"--ready-event="));
  }
  if (mode == L"storm") {
    return runStormMode(getArgValue(argc, argv, L"--mount="));
  }
  if (mode == L"shm_grow_reader") {
    return runShmGrowReaderMode(getArgValue(argc, argv, L"--shm="),
                                getArgValue(argc, argv, L"--ready-event="),
                                getArgValue(argc, argv, L"--stop-event="));
  }
  return 1;
}
