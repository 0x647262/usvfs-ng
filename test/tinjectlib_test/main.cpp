#include <atomic>
#include <string>

#include <boost/filesystem.hpp>
#include <boost/type_traits.hpp>
#include <gtest/gtest.h>
#include <injectlib.h>
#include <spdlog/sinks/stdout_sinks.h>
#include <spdlog/spdlog.h>
#include <winapi.h>

using namespace usvfs::shared;
using namespace InjectLib;

#ifndef STATUS_BREAKPOINT
#define STATUS_BREAKPOINT ((DWORD)0x80000003L)
#endif

#if BOOST_ARCH_X86_64
static const wchar_t INJECT_BIN[] = L"testinject_bin_x64.exe";
#else
static const wchar_t INJECT_BIN[] = L"testinject_bin_x86.exe";
#endif

#if BOOST_ARCH_X86_64
static const wchar_t INJECT_LIB[] = L"testinject_dll_x64.dll";
#else
static const wchar_t INJECT_LIB[] = L"testinject_dll_x86.dll";
#endif

namespace
{

constexpr DWORD kWaitTimeoutMs  = 10000;
constexpr DWORD kEventTimeoutMs = 5000;

std::wstring uniqueEventName(const wchar_t* tag)
{
  static std::atomic<uint32_t> counter{0};
  return std::wstring(L"Local\\usvfs_tinject_") + tag + L"_" +
         std::to_wstring(::GetCurrentProcessId()) + L"_" +
         std::to_wstring(counter.fetch_add(1, std::memory_order_relaxed));
}

struct ScopedHandle
{
  HANDLE handle{nullptr};
  explicit ScopedHandle(HANDLE h = nullptr) noexcept : handle(h) {}
  ~ScopedHandle() noexcept
  {
    if (handle != nullptr && handle != INVALID_HANDLE_VALUE) {
      ::CloseHandle(handle);
    }
  }
  ScopedHandle(const ScopedHandle&)            = delete;
  ScopedHandle& operator=(const ScopedHandle&) = delete;
};

struct ScopedEnvVar
{
  std::wstring name;
  std::wstring prev;
  bool hadPrev{false};

  ScopedEnvVar(const wchar_t* varName, const std::wstring& value) : name(varName)
  {
    const DWORD needed = ::GetEnvironmentVariableW(varName, nullptr, 0);
    if (needed > 0) {
      prev.resize(needed);
      const DWORD copied = ::GetEnvironmentVariableW(varName, prev.data(), needed);
      if (copied > 0 && copied < needed) {
        prev.resize(copied);
        hadPrev = true;
      }
    }
    ::SetEnvironmentVariableW(varName, value.c_str());
  }

  ~ScopedEnvVar() noexcept
  {
    ::SetEnvironmentVariableW(name.c_str(), hadPrev ? prev.c_str() : nullptr);
  }

  ScopedEnvVar(const ScopedEnvVar&)            = delete;
  ScopedEnvVar& operator=(const ScopedEnvVar&) = delete;
};

struct ScopedErrorMode
{
  UINT prev;
  explicit ScopedErrorMode(UINT mode) noexcept : prev(::SetErrorMode(mode)) {}
  ~ScopedErrorMode() noexcept { ::SetErrorMode(prev); }
  ScopedErrorMode(const ScopedErrorMode&)            = delete;
  ScopedErrorMode& operator=(const ScopedErrorMode&) = delete;
};

bool spawn(HANDLE& processHandle, HANDLE& threadHandle, DWORD flags = CREATE_SUSPENDED,
           std::wstring cmdLine = {})
{
  STARTUPINFOW si{};
  si.cb = sizeof(si);

  PROCESS_INFORMATION pi{};
  BOOL success =
      ::CreateProcessW(INJECT_BIN, cmdLine.empty() ? nullptr : cmdLine.data(), nullptr,
                       nullptr, FALSE, flags, nullptr, nullptr, &si, &pi);

  if (!success) {
    throw windows_error("failed to start process");
  }

  processHandle = pi.hProcess;
  threadHandle  = pi.hThread;

  return true;
}

}  // namespace

TEST(InjectingTest, InjectionNoInit)
{
  const std::wstring loadName = uniqueEventName(L"load_noinit");
  ScopedHandle hLoad(::CreateEventW(nullptr, TRUE, FALSE, loadName.c_str()));
  ASSERT_NE(nullptr, hLoad.handle);
  ScopedEnvVar loadEnv(L"USVFS_TEST_LOAD_EVENT", loadName);

  HANDLE process = nullptr;
  HANDLE thread  = nullptr;
  spawn(process, thread);
  ScopedHandle pGuard(process);
  ScopedHandle tGuard(thread);

  EXPECT_NO_THROW(InjectLib::InjectDLL(process, thread, INJECT_LIB));
  ResumeThread(thread);

  EXPECT_EQ(WAIT_OBJECT_0, ::WaitForSingleObject(hLoad.handle, kEventTimeoutMs));

  const DWORD waitRes = ::WaitForSingleObject(process, kWaitTimeoutMs);
  ASSERT_EQ(WAIT_OBJECT_0, waitRes);
  DWORD exitCode = 0xDEADBEEFu;
  ASSERT_TRUE(::GetExitCodeProcess(process, &exitCode));
  EXPECT_EQ(static_cast<DWORD>(NO_ERROR), exitCode);
}

TEST(InjectingTest, InjectionSimpleInit)
{
  HANDLE process = nullptr;
  HANDLE thread  = nullptr;
  spawn(process, thread);
  ScopedHandle pGuard(process);
  ScopedHandle tGuard(thread);

  EXPECT_NO_THROW(InjectLib::InjectDLL(process, thread, INJECT_LIB, "InitNoParam"));
  ResumeThread(thread);

  const DWORD waitRes = ::WaitForSingleObject(process, kWaitTimeoutMs);
  ASSERT_EQ(WAIT_OBJECT_0, waitRes);
  DWORD exitCode = 0xDEADBEEFu;
  ASSERT_TRUE(::GetExitCodeProcess(process, &exitCode));
  EXPECT_EQ(10001u, exitCode);
}

TEST(InjectingTest, InjectionComplexInit)
{
  static const WCHAR param[] = L"magic_parameter";
  HANDLE process             = nullptr;
  HANDLE thread              = nullptr;
  spawn(process, thread);
  ScopedHandle pGuard(process);
  ScopedHandle tGuard(thread);

  // Include the terminating NUL so wcscmp inside InitComplexParam never over-reads.
  EXPECT_NO_THROW(InjectLib::InjectDLL(process, thread, INJECT_LIB, "InitComplexParam",
                                       reinterpret_cast<LPCVOID>(param),
                                       (wcslen(param) + 1) * sizeof(WCHAR)));
  ResumeThread(thread);

  const DWORD waitRes = ::WaitForSingleObject(process, kWaitTimeoutMs);
  ASSERT_EQ(WAIT_OBJECT_0, waitRes);
  DWORD exitCode = 0xDEADBEEFu;
  ASSERT_TRUE(::GetExitCodeProcess(process, &exitCode));
  EXPECT_EQ(10002u, exitCode);
}

TEST(InjectingTest, InjectionNoQuitInit)
{
  const std::wstring loadName = uniqueEventName(L"load_noquit");
  const std::wstring initName = uniqueEventName(L"init_noquit");
  ScopedHandle hLoad(::CreateEventW(nullptr, TRUE, FALSE, loadName.c_str()));
  ScopedHandle hInit(::CreateEventW(nullptr, TRUE, FALSE, initName.c_str()));
  ASSERT_NE(nullptr, hLoad.handle);
  ASSERT_NE(nullptr, hInit.handle);
  ScopedEnvVar loadEnv(L"USVFS_TEST_LOAD_EVENT", loadName);
  ScopedEnvVar initEnv(L"USVFS_TEST_INIT_EVENT", initName);

  HANDLE process = nullptr;
  HANDLE thread  = nullptr;
  spawn(process, thread);
  ScopedHandle pGuard(process);
  ScopedHandle tGuard(thread);

  EXPECT_NO_THROW(InjectLib::InjectDLL(process, thread, INJECT_LIB, "InitNoQuit"));
  ResumeThread(thread);

  EXPECT_EQ(WAIT_OBJECT_0, ::WaitForSingleObject(hLoad.handle, kEventTimeoutMs));
  EXPECT_EQ(WAIT_OBJECT_0, ::WaitForSingleObject(hInit.handle, kEventTimeoutMs));

  const DWORD waitRes = ::WaitForSingleObject(process, kWaitTimeoutMs);
  ASSERT_EQ(WAIT_OBJECT_0, waitRes);
  DWORD exitCode = 0xDEADBEEFu;
  ASSERT_TRUE(::GetExitCodeProcess(process, &exitCode));
  EXPECT_EQ(0u, exitCode);
}

TEST(InjectingTest, InjectionSkipInit)
{
  const std::wstring loadName = uniqueEventName(L"load_skip");
  ScopedHandle hLoad(::CreateEventW(nullptr, TRUE, FALSE, loadName.c_str()));
  ASSERT_NE(nullptr, hLoad.handle);
  ScopedEnvVar loadEnv(L"USVFS_TEST_LOAD_EVENT", loadName);

  HANDLE process = nullptr;
  HANDLE thread  = nullptr;
  spawn(process, thread);
  ScopedHandle pGuard(process);
  ScopedHandle tGuard(thread);

  EXPECT_NO_THROW(InjectLib::InjectDLL(process, thread, INJECT_LIB, "__InitInvalid",
                                       nullptr, 0, true));
  ResumeThread(thread);

  EXPECT_EQ(WAIT_OBJECT_0, ::WaitForSingleObject(hLoad.handle, kEventTimeoutMs));

  const DWORD waitRes = ::WaitForSingleObject(process, kWaitTimeoutMs);
  ASSERT_EQ(WAIT_OBJECT_0, waitRes);
  DWORD exitCode = 0xDEADBEEFu;
  ASSERT_TRUE(::GetExitCodeProcess(process, &exitCode));
  EXPECT_EQ(static_cast<DWORD>(NO_ERROR), exitCode);
}

TEST(InjectingTest, InjectionMissingInitFailsWhenNotSkipped)
{
  ScopedErrorMode errMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);

  HANDLE process = nullptr;
  HANDLE thread  = nullptr;
  spawn(process, thread);
  ScopedHandle pGuard(process);
  ScopedHandle tGuard(thread);

  EXPECT_NO_THROW(InjectLib::InjectDLL(process, thread, INJECT_LIB, "__InitInvalid",
                                       nullptr, 0, false));
  ResumeThread(thread);

  const DWORD waitRes = ::WaitForSingleObject(process, kWaitTimeoutMs);
  ASSERT_EQ(WAIT_OBJECT_0, waitRes);
  DWORD exitCode = 0xDEADBEEFu;
  ASSERT_TRUE(::GetExitCodeProcess(process, &exitCode));
  // On 64-bit Windows, an int3 (0xCC) inside a 32-bit WOW64 process raises
  // STATUS_WX86_BREAKPOINT (0x4000001F); native x64/x86 raises STATUS_BREAKPOINT.
  constexpr DWORD kStatusWx86Breakpoint = 0x4000001Fu;
  EXPECT_TRUE(exitCode == static_cast<DWORD>(STATUS_BREAKPOINT) ||
              exitCode == kStatusWx86Breakpoint)
      << "unexpected exitCode=0x" << std::hex << exitCode;
}

TEST(InjectingTest, InjectionLiveAttachCreateRemoteThread)
{
  const std::wstring loadName  = uniqueEventName(L"load_live");
  const std::wstring initName  = uniqueEventName(L"init_live");
  const std::wstring readyName = uniqueEventName(L"ready_live");
  const std::wstring stopName  = uniqueEventName(L"stop_live");

  ScopedHandle hLoad(::CreateEventW(nullptr, TRUE, FALSE, loadName.c_str()));
  ScopedHandle hInit(::CreateEventW(nullptr, TRUE, FALSE, initName.c_str()));
  ScopedHandle hReady(::CreateEventW(nullptr, TRUE, FALSE, readyName.c_str()));
  ScopedHandle hStop(::CreateEventW(nullptr, TRUE, FALSE, stopName.c_str()));
  ASSERT_NE(nullptr, hLoad.handle);
  ASSERT_NE(nullptr, hInit.handle);
  ASSERT_NE(nullptr, hReady.handle);
  ASSERT_NE(nullptr, hStop.handle);

  ScopedEnvVar loadEnv(L"USVFS_TEST_LOAD_EVENT", loadName);
  ScopedEnvVar initEnv(L"USVFS_TEST_INIT_EVENT", initName);

  std::wstring cmd = std::wstring(L"\"") + INJECT_BIN + L"\" --ready-event=" +
                     readyName + L" --stop-event=" + stopName;
  HANDLE process   = nullptr;
  HANDLE thread    = nullptr;
  spawn(process, thread, 0, cmd);
  ScopedHandle pGuard(process);
  ScopedHandle tGuard(thread);

  ASSERT_EQ(WAIT_OBJECT_0, ::WaitForSingleObject(hReady.handle, kEventTimeoutMs));

  EXPECT_NO_THROW(
      InjectLib::InjectDLL(process, INVALID_HANDLE_VALUE, INJECT_LIB, "InitNoQuit"));

  EXPECT_EQ(WAIT_OBJECT_0, ::WaitForSingleObject(hLoad.handle, kEventTimeoutMs));
  EXPECT_EQ(WAIT_OBJECT_0, ::WaitForSingleObject(hInit.handle, kEventTimeoutMs));

  ::SetEvent(hStop.handle);

  const DWORD waitRes = ::WaitForSingleObject(process, kWaitTimeoutMs);
  ASSERT_EQ(WAIT_OBJECT_0, waitRes);
  DWORD exitCode = 0xDEADBEEFu;
  ASSERT_TRUE(::GetExitCodeProcess(process, &exitCode));
  EXPECT_EQ(0u, exitCode);
}

int main(int argc, char** argv)
{
  auto logger = spdlog::stdout_logger_mt("usvfs");
  logger->set_level(spdlog::level::warn);

  boost::filesystem::path filePath(winapi::wide::getModuleFileName(nullptr));
  SetCurrentDirectoryW(filePath.parent_path().wstring().c_str());

  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
