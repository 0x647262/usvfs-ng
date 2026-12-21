#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <thread>

#include <boost/interprocess/shared_memory_object.hpp>
#include <gtest/gtest.h>
#include <spdlog/sinks/null_sink.h>
#include <spdlog/spdlog.h>
#include <test_helpers.h>

#include <directory_tree.h>
#include <shmlogger.h>
#include <tree_container.h>
#include <usvfs.h>
#include <usvfsparameters.h>
#include <windows_sane.h>

namespace stdfs = std::filesystem;
namespace ush   = usvfs::shared;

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

std::wstring workerExePath()
{
  wchar_t exe[MAX_PATH]{};
  ::GetModuleFileNameW(nullptr, exe, MAX_PATH);
  stdfs::path p(exe);
  p.replace_filename(sizeof(void*) == 4 ? L"usvfs_stress_worker_x86.exe"
                                        : L"usvfs_stress_worker_x64.exe");
  return p.wstring();
}

void writeSeedFile(const stdfs::path& path, const char* content = "data")
{
  stdfs::create_directories(path.parent_path());
  std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
  ofs << content;
}

std::string uniqueTag(const char* prefix)
{
  static std::atomic<uint32_t> counter{0};
  return std::string(prefix) + "_" + std::to_string(::GetCurrentProcessId()) + "_" +
         std::to_string(::GetTickCount64()) + "_" +
         std::to_string(counter.fetch_add(1, std::memory_order_relaxed));
}

struct TempDirGuard
{
  stdfs::path path;
  explicit TempDirGuard(const std::string& tag)
      : path(stdfs::temp_directory_path() / tag)
  {
    std::error_code ec;
    stdfs::remove_all(path, ec);
    stdfs::create_directories(path, ec);
  }
  ~TempDirGuard()
  {
    std::error_code ec;
    stdfs::remove_all(path, ec);
  }
};

std::unique_ptr<usvfsParameters, decltype(&usvfsFreeParameters)>
makeTestParams(const std::string& instanceName)
{
  std::unique_ptr<usvfsParameters, decltype(&usvfsFreeParameters)> p(
      usvfsCreateParameters(), &usvfsFreeParameters);
  usvfsSetInstanceName(p.get(), instanceName.c_str());
  usvfsSetDebugMode(p.get(), false);
  usvfsSetLogLevel(p.get(), LogLevel::Warning);
  usvfsSetCrashDumpType(p.get(), CrashDumpsType::None);
  usvfsSetCrashDumpPath(p.get(), "");
  return p;
}

}  // namespace

TEST(UsvfsStressTest, SixteenThreadReadWriteEnumStorm)
{
  const std::string tag = uniqueTag("usvfs_storm");
  TempDirGuard temp(tag);
  const stdfs::path mountDir     = temp.path / "mount";
  const stdfs::path overwriteDir = temp.path / "overwrite";
  stdfs::create_directories(mountDir);
  stdfs::create_directories(overwriteDir);

  // Create 20 mod directories x 25 files = 500 virtual files.
  for (int m = 0; m < 20; ++m) {
    wchar_t modName[32]{};
    swprintf_s(modName, L"mod_%02d", m);
    const stdfs::path modDir = temp.path / "mods" / modName;
    for (int f = 0; f < 25; ++f) {
      wchar_t leaf[32]{};
      swprintf_s(leaf, L"m%02d_f%02d.txt", m, f);
      writeSeedFile(modDir / leaf, "payload");
    }
  }

  auto params = makeTestParams(tag);
  ASSERT_TRUE(usvfsCreateVFS(params.get()));

  for (int m = 0; m < 20; ++m) {
    wchar_t modName[32]{};
    swprintf_s(modName, L"mod_%02d", m);
    const stdfs::path modDir = temp.path / "mods" / modName;
    ASSERT_TRUE(usvfsVirtualLinkDirectoryStatic(modDir.c_str(), mountDir.c_str(),
                                                LINKFLAG_RECURSIVE));
  }
  ASSERT_TRUE(
      usvfsVirtualLinkDirectoryStatic(overwriteDir.c_str(), mountDir.c_str(),
                                      LINKFLAG_RECURSIVE | LINKFLAG_CREATETARGET));

  const std::wstring worker = workerExePath();
  std::wstring cmd = L"\"" + worker + L"\" --mode=storm --mount=" + mountDir.wstring();
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};
  ASSERT_TRUE(usvfsCreateProcessHooked(worker.c_str(), cmd.data(), nullptr, nullptr,
                                       FALSE, 0, nullptr, nullptr, &si, &pi));

  const DWORD waitRes = ::WaitForSingleObject(pi.hProcess, 60000);
  if (waitRes != WAIT_OBJECT_0) {
    ::TerminateProcess(pi.hProcess, 99);
  }
  DWORD exitCode = 99;
  ::GetExitCodeProcess(pi.hProcess, &exitCode);
  ::CloseHandle(pi.hThread);
  ::CloseHandle(pi.hProcess);

  usvfsDisconnectVFS();
  ASSERT_EQ(waitRes, WAIT_OBJECT_0) << "storm worker timed out";
  EXPECT_EQ(exitCode, 0u);
}

TEST(UsvfsStressTest, ConcurrentMultiProcessSHMGrowth)
{
  if (spdlog::get("usvfs") == nullptr) {
    spdlog::create<spdlog::sinks::null_sink_mt>("usvfs");
  }

  const std::string tag     = uniqueTag("usvfs_grow");
  const std::string shmName = tag + "_1";
  boost::interprocess::shared_memory_object::remove(shmName.c_str());

  // Start at 64 KiB so inserting 3,200 nodes forces multiple real SHM doublings
  // (_1 -> _2 -> _3 -> _4 -> ...) while 8 child reader threads read concurrently.
  IntContainer tree(shmName, 64 * 1024);
  const std::string initialShmName = tree.shmName();

  for (int i = 0; i < 16; ++i) {
    char pathBuf[64]{};
    std::snprintf(pathBuf, sizeof(pathBuf), R"(C:\grow\g_%04d.txt)", i);
    ASSERT_NE(nullptr, tree.addFile(pathBuf, i, 0, true).get());
  }

  const std::wstring readyEventName =
      L"Local\\usvfs_stress_grow_ready_" + std::wstring(tag.begin(), tag.end());
  const std::wstring stopEventName =
      L"Local\\usvfs_stress_stop_" + std::wstring(tag.begin(), tag.end());
  HANDLE hReady = ::CreateEventW(nullptr, TRUE, FALSE, readyEventName.c_str());
  HANDLE hStop  = ::CreateEventW(nullptr, TRUE, FALSE, stopEventName.c_str());
  ASSERT_NE(hReady, nullptr);
  ASSERT_NE(hStop, nullptr);

  const std::wstring worker = workerExePath();
  std::wstring cmd = L"\"" + worker + L"\" --mode=shm_grow_reader --shm=" +
                     std::wstring(shmName.begin(), shmName.end()) + L" --ready-event=" +
                     readyEventName + L" --stop-event=" + stopEventName;
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};
  ASSERT_TRUE(::CreateProcessW(worker.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0,
                               nullptr, nullptr, &si, &pi));

  // Wait until all 8 child reader threads are actively reading before growing SHM.
  const DWORD readyRes = ::WaitForSingleObject(hReady, 10000);
  if (readyRes != WAIT_OBJECT_0) {
    ::SetEvent(hStop);
    ::TerminateProcess(pi.hProcess, 98);
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    ::CloseHandle(hReady);
    ::CloseHandle(hStop);
    FAIL() << "shm_grow_reader worker failed to signal ready";
  }

  for (int i = 16; i < 3200; ++i) {
    char pathBuf[64]{};
    std::snprintf(pathBuf, sizeof(pathBuf), R"(C:\grow\g_%04d.txt)", i);
    ASSERT_NE(nullptr, tree.addFile(pathBuf, i, 0, true).get());
  }

  const std::string finalShmName = tree.shmName();
  ::Sleep(50);
  ::SetEvent(hStop);

  const DWORD waitRes = ::WaitForSingleObject(pi.hProcess, 30000);
  if (waitRes != WAIT_OBJECT_0) {
    ::TerminateProcess(pi.hProcess, 99);
  }
  DWORD exitCode = 99;
  ::GetExitCodeProcess(pi.hProcess, &exitCode);
  ::CloseHandle(pi.hThread);
  ::CloseHandle(pi.hProcess);
  ::CloseHandle(hReady);
  ::CloseHandle(hStop);

  ASSERT_NE(initialShmName, finalShmName)
      << "expected real SHM block growth from 64 KiB starting size";
  ASSERT_EQ(waitRes, WAIT_OBJECT_0) << "shm_grow_reader worker timed out";
  EXPECT_EQ(exitCode, 0u);
}

TEST(UsvfsStressTest, CrossProcessMutexAbandonedCrashRecovery)
{
  if (spdlog::get("usvfs") == nullptr) {
    spdlog::create<spdlog::sinks::null_sink_mt>("usvfs");
  }

  const std::string tag     = uniqueTag("usvfs_abandoned");
  const std::string shmName = tag + "_1";
  boost::interprocess::shared_memory_object::remove(shmName.c_str());

  IntContainer tree(shmName, 64 * 1024);
  ASSERT_NE(nullptr, tree.addFile(R"(C:\base\init.txt)", 123, 0, true).get());

  const std::wstring eventName =
      L"Local\\usvfs_stress_ready_" + std::wstring(tag.begin(), tag.end());
  HANDLE hReady = ::CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());
  ASSERT_NE(hReady, nullptr);

  const std::wstring worker = workerExePath();
  std::wstring cmd = L"\"" + worker + L"\" --mode=hold-lock --shm=" +
                     std::wstring(shmName.begin(), shmName.end()) + L" --event=" +
                     eventName;
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};
  ASSERT_TRUE(::CreateProcessW(worker.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0,
                               nullptr, nullptr, &si, &pi));

  const DWORD readyRes = ::WaitForSingleObject(hReady, 10000);
  ASSERT_EQ(readyRes, WAIT_OBJECT_0) << "hold-lock worker failed to signal";

  // Brutally terminate worker WHILE it owns the cross-process writer mutex and
  // leaves TreeMeta::writerActive set to 1.
  ASSERT_TRUE(::TerminateProcess(pi.hProcess, 1));
  ASSERT_EQ(::WaitForSingleObject(pi.hProcess, 5000), WAIT_OBJECT_0);
  ::CloseHandle(pi.hThread);
  ::CloseHandle(pi.hProcess);
  ::CloseHandle(hReady);

  // Bounded watchdog: first exercise READER-ONLY recovery via acquireRead()'s
  // WAIT_ABANDONED probe, then confirm writer recovery via addFile().
  std::atomic<bool> readerRecovered{false};
  std::atomic<bool> writerRecovered{false};
  std::atomic<int> readerInitVal{0};
  std::atomic<int> initVal{0};
  std::atomic<int> newVal{0};
  std::thread recoveryThread([&]() {
    tree.withReadLock([&]() {
      const auto* nInit = tree->findNodeRaw(R"(C:\base\init.txt)");
      readerInitVal.store(nInit ? nInit->data() : -1);
    });
    readerRecovered.store(true);

    auto node = tree.addFile(R"(C:\base\recovered.txt)", 456, 0, true);
    if (node.get() != nullptr) {
      tree.withReadLock([&]() {
        const auto* nInit = tree->findNodeRaw(R"(C:\base\init.txt)");
        const auto* nNew  = tree->findNodeRaw(R"(C:\base\recovered.txt)");
        initVal.store(nInit ? nInit->data() : -1);
        newVal.store(nNew ? nNew->data() : -1);
      });
      writerRecovered.store(true);
    }
  });

  for (int i = 0; i < 100 && !writerRecovered.load(); ++i) {
    ::Sleep(100);
  }
  if (!readerRecovered.load() || !writerRecovered.load()) {
    // Avoid std::terminate() on joinable thread if recovery actually deadlocked.
    recoveryThread.detach();
    FAIL() << "WAIT_ABANDONED recovery timed out (reader=" << readerRecovered.load()
           << ", writer=" << writerRecovered.load() << ")";
  }
  recoveryThread.join();

  EXPECT_EQ(readerInitVal.load(), 123);
  EXPECT_EQ(initVal.load(), 123);
  EXPECT_EQ(newVal.load(), 456);
}

TEST(UsvfsStressTest, CrossProcessDeadReaderSlotReclamation)
{
  if (spdlog::get("usvfs") == nullptr) {
    spdlog::create<spdlog::sinks::null_sink_mt>("usvfs");
  }

  const std::string tag     = uniqueTag("usvfs_dead_reader");
  const std::string shmName = tag + "_1";
  boost::interprocess::shared_memory_object::remove(shmName.c_str());

  IntContainer tree(shmName, 64 * 1024);
  ASSERT_NE(nullptr, tree.addFile(R"(C:\base\init.txt)", 123, 0, true).get());

  const std::wstring eventName =
      L"Local\\usvfs_stress_dead_reader_" + std::wstring(tag.begin(), tag.end());
  HANDLE hReady = ::CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());
  ASSERT_NE(hReady, nullptr);

  const std::wstring worker = workerExePath();
  std::wstring cmd = L"\"" + worker + L"\" --mode=hold-read-lock --shm=" +
                     std::wstring(shmName.begin(), shmName.end()) + L" --event=" +
                     eventName;
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};
  ASSERT_TRUE(::CreateProcessW(worker.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0,
                               nullptr, nullptr, &si, &pi));

  const DWORD readyRes = ::WaitForSingleObject(hReady, 10000);
  ASSERT_EQ(readyRes, WAIT_OBJECT_0) << "hold-read-lock worker failed to signal";

  // Brutally terminate worker WHILE it holds a reader slot (activeReaders == 1).
  ASSERT_TRUE(::TerminateProcess(pi.hProcess, 1));
  ASSERT_EQ(::WaitForSingleObject(pi.hProcess, 5000), WAIT_OBJECT_0);
  ::CloseHandle(pi.hThread);
  ::CloseHandle(pi.hProcess);
  ::CloseHandle(hReady);

  std::atomic<bool> writerCompleted{false};
  std::atomic<int> writtenVal{0};
  std::thread writerThread([&]() {
    auto node = tree.addFile(R"(C:\base\after_dead_reader.txt)", 789, 0, true);
    if (node.get() != nullptr) {
      tree.withReadLock([&]() {
        const auto* n = tree->findNodeRaw(R"(C:\base\after_dead_reader.txt)");
        writtenVal.store(n ? n->data() : -1);
      });
      writerCompleted.store(true);
    }
  });

  for (int i = 0; i < 100 && !writerCompleted.load(); ++i) {
    ::Sleep(100);
  }
  if (!writerCompleted.load()) {
    // Avoid std::terminate() on joinable thread if dead reader slot hung the writer.
    writerThread.detach();
    FAIL() << "dead reader slot reclamation timed out";
  }
  writerThread.join();

  EXPECT_EQ(writtenVal.load(), 789);
}

TEST(UsvfsStressTest, ShmLogChannelAbandonedMutexAndCorruptHeaderRecovery)
{
  const std::string tag = uniqueTag("usvfs_log_recover");
  usvfs::detail::ShmLogChannel channel;
  channel.create(tag);

  const char seed[] = "level=info logger=usvfs msg=\"seed\"";
  ASSERT_TRUE(channel.push(seed, sizeof(seed) - 1));

  const std::wstring eventName =
      L"Local\\usvfs_stress_log_ready_" + std::wstring(tag.begin(), tag.end());
  HANDLE hReady = ::CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());
  ASSERT_NE(hReady, nullptr);

  const std::wstring worker = workerExePath();
  std::wstring cmd = L"\"" + worker + L"\" --mode=hold-log-mutex --shm=" +
                     std::wstring(tag.begin(), tag.end()) + L" --ready-event=" +
                     eventName;
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};
  ASSERT_TRUE(::CreateProcessW(worker.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0,
                               nullptr, nullptr, &si, &pi));

  const DWORD readyRes = ::WaitForSingleObject(hReady, 10000);
  ASSERT_EQ(readyRes, WAIT_OBJECT_0) << "hold-log-mutex worker failed to signal";

  // Brutally terminate worker while it holds Local\usvfs_log_mutex_<tag> and
  // after it corrupted header.head / header.count to 999999.
  ASSERT_TRUE(::TerminateProcess(pi.hProcess, 9));
  ASSERT_EQ(::WaitForSingleObject(pi.hProcess, 5000), WAIT_OBJECT_0);
  ::CloseHandle(pi.hThread);
  ::CloseHandle(pi.hProcess);
  ::CloseHandle(hReady);

  const char afterMsg[] = "level=info logger=usvfs msg=\"recovered\"";
  ASSERT_TRUE(channel.push(afterMsg, sizeof(afterMsg) - 1));

  char buf[usvfs::detail::ShmLogRingBuffer::kSlotSize]{};
  ASSERT_TRUE(channel.tryPop(buf, sizeof(buf)));
  EXPECT_STREQ(afterMsg, buf);
}

int main(int argc, char* argv[])
{
  // Preload USVFS DLL before /DELAYLOAD:usvfs_<arch>.dll resolves on first call.
  const auto usvfs_dll =
      test::path_of_usvfs_lib(test::platform_dependant_executable("usvfs", "dll"));
  test::ScopedLoadLibrary loadDll(usvfs_dll.c_str());
  if (!loadDll) {
    std::wcerr << L"ERROR: failed to load usvfs dll: " << usvfs_dll.c_str() << L", "
               << ::GetLastError() << L"\n";
    return 3;
  }

  testing::InitGoogleTest(&argc, argv);
  usvfsInitLogging(false);
  return RUN_ALL_TESTS();
}
