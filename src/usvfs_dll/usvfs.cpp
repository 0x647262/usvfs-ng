/*
Userspace Virtual Filesystem

Copyright (C) 2015 Sebastian Herbord. All rights reserved.

This file is part of usvfs.

usvfs is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

usvfs is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with usvfs. If not, see <http://www.gnu.org/licenses/>.
*/
#include "usvfs.h"

#include <filesystem>
#include <iomanip>
#include <memory>
#include <sstream>

#include "crash_dump.h"
#include "hook_engine.h"
#include "hookcallcontext.h"
#include "hookmanager.h"
#include "logfmt.h"
#include "loghelpers.h"
#include "redirectiontree.h"
#include "usvfs_version.h"
#include "usvfsparametersprivate.h"
#include "virtual_linker.h"

#include <inject.h>
#include <shmlogger.h>
#include <spdlog/sinks/null_sink.h>
#include <spdlog/sinks/stdout_sinks.h>
#include <stringcast.h>
#include <winapi.h>

namespace ush = usvfs::shared;

using usvfs::log::ConvertLogLevel;

namespace
{

struct VfsRuntime
{
  std::unique_ptr<usvfs::HookManager> manager;
  std::unique_ptr<usvfs::HookContext> standaloneContext;

  usvfs::HookContext* activeContext() const noexcept
  {
    return manager ? manager->context() : standaloneContext.get();
  }
};

std::shared_ptr<VfsRuntime> g_Runtime;
SRWLOCK g_RuntimeLock = SRWLOCK_INIT;
HMODULE g_DllModule   = nullptr;

std::shared_ptr<VfsRuntime> activeRuntime() noexcept
{
  ::AcquireSRWLockShared(&g_RuntimeLock);
  std::shared_ptr<VfsRuntime> rt = g_Runtime;
  ::ReleaseSRWLockShared(&g_RuntimeLock);
  return rt;
}

void ensureTempLogger()
{
  if (spdlog::get("usvfs").get() == nullptr) {
    spdlog::create<spdlog::sinks::null_sink_mt>("usvfs");
  }
  if (spdlog::get("hooks").get() == nullptr) {
    spdlog::create<spdlog::sinks::null_sink_mt>("hooks");
  }
}

void InitLoggingInternal(bool toConsole, bool connectExistingSHM)
{
  try {
    if (!toConsole && !SHMLogger::isInstantiated()) {
      if (connectExistingSHM) {
        SHMLogger::open("usvfs");
      } else {
        SHMLogger::create("usvfs");
      }
    }

    spdlog::drop("usvfs");
#pragma message("need a customized name for the shm")
    auto logger = spdlog::get("usvfs");
    if (logger.get() == nullptr) {
      logger = toConsole ? spdlog::create<spdlog::sinks::stdout_sink_mt>("usvfs")
                         : spdlog::create<usvfs::sinks::shm_sink>("usvfs", "usvfs");
      if (toConsole) {
        logger->set_formatter(std::make_unique<usvfs::log::LogfmtFormatter>());
      } else {
        logger->set_pattern("%v");
      }
    }
    logger->set_level(spdlog::level::debug);

    spdlog::drop("hooks");
    logger = spdlog::get("hooks");
    if (logger.get() == nullptr) {
      logger = toConsole ? spdlog::create<spdlog::sinks::stdout_sink_mt>("hooks")
                         : spdlog::create<usvfs::sinks::shm_sink>("hooks", "usvfs");
      if (toConsole) {
        logger->set_formatter(std::make_unique<usvfs::log::LogfmtFormatter>());
      } else {
        logger->set_pattern("%v");
      }
    }
    logger->set_level(spdlog::level::debug);
  } catch (const std::exception&) {
    ensureTempLogger();
    if (spdlog::get("hooks").get() == nullptr) {
      spdlog::create<spdlog::sinks::null_sink_mt>("hooks");
    }
  }

  spdlog::get("usvfs")->info("usvfs dll {} initialized in process {}",
                             USVFS_VERSION_STRING, GetCurrentProcessId());
}

void SetLogLevel(LogLevel level)
{
  const auto spdLevel = ConvertLogLevel(level);
  spdlog::get("usvfs")->set_level(spdLevel);
  auto hooksLogger = spdlog::get("hooks");
  hooksLogger->set_level(spdLevel);
  usvfs::log::setHooksDebugEnabled(hooksLogger->should_log(spdlog::level::debug));
}

bool processStillActive(DWORD pid)
{
  HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (proc == nullptr) {
    return false;
  }

  ON_BLOCK_EXIT([proc]() {
    if (proc != INVALID_HANDLE_VALUE) {
      ::CloseHandle(proc);
    }
  });

  DWORD exitCode = 0;
  if (!GetExitCodeProcess(proc, &exitCode)) {
    spdlog::get("usvfs")->warn("failed to query exit code on process {}: {}", pid,
                               ::GetLastError());
    return false;
  }
  return exitCode == STILL_ACTIVE;
}

}  // namespace

//
// Logging & parameter exports
//

void WINAPI usvfsInitLogging(bool toConsole)
{
  InitLoggingInternal(toConsole, false);
}

extern "C" DLLEXPORT bool WINAPI usvfsGetLogMessages(LPSTR buffer, size_t size,
                                                     bool blocking)
{
  if (buffer == nullptr || size == 0) {
    return false;
  }

  buffer[0] = '\0';
  try {
    auto logger = SHMLogger::instancePtr();
    if (!logger) {
      return false;
    }
    if (blocking) {
      return logger->get(buffer, size);
    }
    return logger->tryGet(buffer, size);
  } catch (const std::exception& e) {
    _snprintf_s(buffer, size, _TRUNCATE, "Failed to retrieve log messages: %s",
                e.what());
    return false;
  }
}

void WINAPI usvfsUpdateParameters(usvfsParameters* p)
{
  if (p == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return;
  }

  ensureTempLogger();
  spdlog::get("usvfs")->info("updating parameters:\n"
                             " . debugMode: {}\n"
                             " . log level: {}\n"
                             " . dump type: {}\n"
                             " . dump path: {}\n"
                             " . delay process: {}ms",
                             p->debugMode, usvfsLogLevelToString(p->logLevel),
                             usvfsCrashDumpTypeToString(p->crashDumpsType),
                             p->crashDumpsPath, p->delayProcessMs);

  const std::wstring dumpPathW =
      ush::string_cast<std::wstring>(p->crashDumpsPath, ush::CodePage::UTF8);
  usvfs::CrashDumpHandler::instance().updateSettings(p->crashDumpsType, dumpPathW);
  SetLogLevel(p->logLevel);

  auto runtime = activeRuntime();
  if (auto* ctx = runtime ? runtime->activeContext() : nullptr) {
    ctx->setDebugParameters(p->logLevel, p->crashDumpsType, p->crashDumpsPath,
                            std::chrono::milliseconds(p->delayProcessMs));
  }
}

//
// Crash dump export
//

int WINAPI usvfsCreateMiniDump(PEXCEPTION_POINTERS exceptionPtrs, CrashDumpsType type,
                               const wchar_t* dumpPath)
{
  return usvfs::CrashDumpHandler::createMiniDump(exceptionPtrs, type, dumpPath);
}

//
// Hook initialization entry point (invoked by injector stub)
//

void __cdecl InitHooks(LPVOID parameters, size_t)
{
  InitLoggingInternal(false, true);

  if (parameters == nullptr) {
    spdlog::get("usvfs")->critical("inithooks called with null parameters");
    return;
  }

  const usvfsParameters* params = reinterpret_cast<usvfsParameters*>(parameters);

  if (params->debugMode) {
    while (!::IsDebuggerPresent()) {
      ::Sleep(100);
    }
  }

  const std::wstring dumpPathW =
      ush::string_cast<std::wstring>(params->crashDumpsPath, ush::CodePage::UTF8);

  if (params->delayProcessMs > 0) {
    ::Sleep(static_cast<unsigned long>(params->delayProcessMs));
  }

  SetLogLevel(params->logLevel);

  auto& crashHandler = usvfs::CrashDumpHandler::instance();
  crashHandler.configure(g_DllModule, params->crashDumpsType, dumpPathW,
                         &usvfs::HookManager::suspendForCrashDump);
  if (crashHandler.isInstalled()) {
    spdlog::get("usvfs")->info("vectored exception handler already active");
  } else {
    crashHandler.install();
  }

  spdlog::get("usvfs")->info(
      "inithooks called {0} in process {1}:{2} (log level {3}, dump type {4}, dump "
      "path {5})",
      params->instanceName, winapi::ansi::getModuleFileName(nullptr),
      ::GetCurrentProcessId(), static_cast<int>(params->logLevel),
      static_cast<int>(params->crashDumpsType), params->crashDumpsPath);

  try {
    auto runtime     = std::make_shared<VfsRuntime>();
    runtime->manager = std::make_unique<usvfs::HookManager>(*params, g_DllModule);

    auto* ctx      = runtime->manager->context();
    auto exePath   = boost::dll::program_location();
    auto libraries = ctx->librariesToForceLoad(exePath.filename().c_str());

    // Publish g_Runtime under exclusive lock BEFORE force-loading DLLs so hooks
    // or ExitProcess triggered during LoadLibraryExW see the live runtime.
    {
      ::AcquireSRWLockExclusive(&g_RuntimeLock);
      g_Runtime = std::move(runtime);
      ::ReleaseSRWLockExclusive(&g_RuntimeLock);
    }

    for (const auto& library : libraries) {
      if (std::filesystem::exists(library)) {
        const auto ret = LoadLibraryExW(library.c_str(), nullptr, 0);
        if (ret) {
          spdlog::get("usvfs")->info("inithooks succeeded to force load {0}",
                                     ush::string_cast<std::string>(library).c_str());
        } else {
          spdlog::get("usvfs")->critical(
              "inithooks failed to force load {0}",
              ush::string_cast<std::string>(library).c_str());
        }
      }
    }

    spdlog::get("usvfs")->info("inithooks in process {0} successful",
                               ::GetCurrentProcessId());
  } catch (const std::exception& e) {
    spdlog::get("usvfs")->debug("failed to initialise hooks: {0}", e.what());
  }
}

//
// Public C ABI
//

void WINAPI usvfsGetCurrentVFSName(char* buffer, size_t size)
{
  if (buffer == nullptr || size == 0) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return;
  }

  buffer[0]    = '\0';
  auto runtime = activeRuntime();
  if (!runtime || runtime->activeContext() == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return;
  }

  auto ctx = usvfs::HookContext::readAccess("usvfsGetCurrentVFSName");
  ush::strncpy_sz(buffer, ctx->callParameters().currentSHMName, size);
}

BOOL WINAPI usvfsCreateVFS(const usvfsParameters* p)
{
  if (p == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }

  usvfs::HookContext::remove(p->instanceName);
  return usvfsConnectVFS(p);
}

BOOL WINAPI usvfsConnectVFS(const usvfsParameters* params)
{
  if (params == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }

  ensureTempLogger();
  try {
    usvfsDisconnectVFS();
    auto runtime = std::make_shared<VfsRuntime>();
    runtime->standaloneContext =
        std::make_unique<usvfs::HookContext>(*params, g_DllModule);
    ::AcquireSRWLockExclusive(&g_RuntimeLock);
    g_Runtime = std::move(runtime);
    ::ReleaseSRWLockExclusive(&g_RuntimeLock);
    return TRUE;
  } catch (const std::exception& e) {
    spdlog::get("usvfs")->debug("failed to connect to vfs: {}", e.what());
    return FALSE;
  }
}

void usvfs::prepareProcessExit()
{
  g_HooksDisabled.store(true, std::memory_order_release);
  std::shared_ptr<VfsRuntime> leakedRuntime;
  {
    ::AcquireSRWLockExclusive(&g_RuntimeLock);
    leakedRuntime = std::move(g_Runtime);
    ::ReleaseSRWLockExclusive(&g_RuntimeLock);
  }
  if (!leakedRuntime || leakedRuntime->activeContext() == nullptr) {
    return;
  }

  // Drain pending async tasks and unregister PID, then intentionally leak the
  // runtime handle so DLL_PROCESS_DETACH static destruction does not invoke
  // DetourDetach / ~HookContext / spdlog under the Windows loader lock.
  {
    auto ctx      = usvfs::HookContext::writeAccess("prepareProcessExit");
    auto& delayed = ctx->delayed();
    if (!delayed.empty()) {
      for (std::future<int>& delayedOp : delayed) {
        delayedOp.get();
      }
      delayed.clear();
    }
    ctx->unregisterCurrentProcess();
  }
  (void)new std::shared_ptr<VfsRuntime>(std::move(leakedRuntime));
}

void WINAPI usvfsDisconnectVFS()
{
  ensureTempLogger();
  spdlog::get("usvfs")->debug("remove from process {}", GetCurrentProcessId());

  std::shared_ptr<VfsRuntime> oldRuntime;
  {
    ::AcquireSRWLockExclusive(&g_RuntimeLock);
    oldRuntime = std::move(g_Runtime);
    ::ReleaseSRWLockExclusive(&g_RuntimeLock);
  }
  const bool hadContext = (oldRuntime && oldRuntime->activeContext() != nullptr);
  oldRuntime.reset();
  if (hadContext) {
    spdlog::get("usvfs")->debug("vfs unloaded");
  }
}

BOOL WINAPI usvfsGetVFSProcessList(size_t* count, LPDWORD processIDs)
{
  if (count == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }

  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    *count = 0;
    return TRUE;
  }

  std::vector<DWORD> pids = ctx->registeredProcesses();
  size_t realCount        = 0;
  for (DWORD pid : pids) {
    if (processStillActive(pid)) {
      if ((realCount < *count) && (processIDs != nullptr)) {
        processIDs[realCount] = pid;
      }
      ++realCount;
    }
  }
  *count = realCount;
  return TRUE;
}

BOOL WINAPI usvfsGetVFSProcessList2(size_t* count, DWORD** buffer)
{
  if (!count || !buffer) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }

  *count       = 0;
  *buffer      = nullptr;
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return FALSE;
  }

  std::vector<DWORD> pids = ctx->registeredProcesses();
  auto last               = std::remove_if(pids.begin(), pids.end(), [](DWORD id) {
    return !processStillActive(id);
  });
  pids.erase(last, pids.end());

  if (pids.empty()) {
    return TRUE;
  }

  *count  = pids.size();
  *buffer = static_cast<DWORD*>(std::calloc(pids.size(), sizeof(DWORD)));
  if (*buffer == nullptr) {
    *count = 0;
    SetLastError(ERROR_OUTOFMEMORY);
    return FALSE;
  }

  std::copy(pids.begin(), pids.end(), *buffer);
  return TRUE;
}

void WINAPI usvfsClearVirtualMappings()
{
  auto runtime = activeRuntime();
  if (!runtime || runtime->activeContext() == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return;
  }
  auto ctx = usvfs::HookContext::writeAccess("usvfsClearVirtualMappings");
  ctx->redirectionTable().clear();
  ctx->inverseTable().clear();
}

BOOL WINAPI usvfsVirtualLinkFile(LPCWSTR source, LPCWSTR destination,
                                 unsigned int flags)
{
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return FALSE;
  }
  if (source == nullptr || destination == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }
  return usvfs::VirtualLinker::linkFile(*ctx, source, destination, flags);
}

BOOL WINAPI usvfsVirtualLinkDirectoryStatic(LPCWSTR source, LPCWSTR destination,
                                            unsigned int flags)
{
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return FALSE;
  }
  if (source == nullptr || destination == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }
  return usvfs::VirtualLinker::linkDirectoryStatic(*ctx, source, destination, flags);
}

BOOL WINAPI usvfsCreateProcessHooked(LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
                                     LPSECURITY_ATTRIBUTES lpProcessAttributes,
                                     LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                     BOOL bInheritHandles, DWORD dwCreationFlags,
                                     LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory,
                                     LPSTARTUPINFOW lpStartupInfo,
                                     LPPROCESS_INFORMATION lpProcessInformation)
{
  auto runtime = activeRuntime();
  if (!runtime || runtime->activeContext() == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return FALSE;
  }

  BOOL susp   = dwCreationFlags & CREATE_SUSPENDED;
  DWORD flags = dwCreationFlags | CREATE_SUSPENDED;

  BOOL blacklisted = FALSE;
  usvfsParameters callParams;
  {
    auto ctx    = usvfs::HookContext::readAccess("usvfsCreateProcessHooked");
    blacklisted = ctx->executableBlacklisted(lpApplicationName, lpCommandLine);
    callParams  = ctx->callParameters();
  }

  BOOL res = CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes,
                            lpThreadAttributes, bInheritHandles, flags, lpEnvironment,
                            lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
  if (!res) {
    spdlog::get("usvfs")->error(
        "failed to spawn {}",
        lpCommandLine ? ush::string_cast<std::string>(lpCommandLine) : "<null>");
    return FALSE;
  }

  if (!blacklisted) {
    std::wstring applicationDirPath = winapi::wide::getModuleFileName(g_DllModule);
    boost::filesystem::path p(applicationDirPath);
    try {
      usvfs::injectProcess(p.parent_path().wstring(), callParams,
                           *lpProcessInformation);
    } catch (const std::exception& e) {
      spdlog::get("usvfs")->error("failed to inject: {}", e.what());
      logExtInfo(e, LogLevel::Error);
      ::TerminateProcess(lpProcessInformation->hProcess, 1);
      ::CloseHandle(lpProcessInformation->hProcess);
      ::CloseHandle(lpProcessInformation->hThread);
      lpProcessInformation->hProcess = nullptr;
      lpProcessInformation->hThread  = nullptr;
      ::SetLastError(ERROR_INVALID_PARAMETER);
      return FALSE;
    }
  }

  if (!susp) {
    ResumeThread(lpProcessInformation->hThread);
  }

  return TRUE;
}

BOOL WINAPI usvfsCreateVFSDump(LPSTR buffer, size_t* size)
{
  if (size == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    *size = 0;
    SetLastError(ERROR_NOT_READY);
    return FALSE;
  }

  std::ostringstream output;
  {
    auto readGuard = usvfs::HookContext::readAccess("usvfsCreateVFSDump");
    usvfs::dumpTree(output, readGuard->redirectionTable());
  }
  const std::string str = output.str();
  if ((buffer != nullptr) && (*size > 0)) {
    strncpy_s(buffer, *size, str.c_str(), _TRUNCATE);
  }
  const bool success = *size >= str.length();
  *size              = str.length();
  return success ? TRUE : FALSE;
}

VOID WINAPI usvfsBlacklistExecutable(LPCWSTR executableName)
{
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return;
  }
  if (executableName == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return;
  }
  ctx->blacklistExecutable(executableName);
}

VOID WINAPI usvfsClearExecutableBlacklist()
{
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return;
  }
  ctx->clearExecutableBlacklist();
}

VOID WINAPI usvfsAddSkipFileSuffix(LPCWSTR fileSuffix)
{
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return;
  }
  if (fileSuffix == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return;
  }
  ctx->addSkipFileSuffix(fileSuffix);
}

VOID WINAPI usvfsClearSkipFileSuffixes()
{
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return;
  }
  ctx->clearSkipFileSuffixes();
}

VOID WINAPI usvfsAddSkipDirectory(LPCWSTR directory)
{
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return;
  }
  if (directory == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return;
  }
  ctx->addSkipDirectory(directory);
}

VOID WINAPI usvfsClearSkipDirectories()
{
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return;
  }
  ctx->clearSkipDirectories();
}

VOID WINAPI usvfsForceLoadLibrary(LPCWSTR processName, LPCWSTR libraryPath)
{
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return;
  }
  if (processName == nullptr || libraryPath == nullptr) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return;
  }
  ctx->forceLoadLibrary(processName, libraryPath);
}

VOID WINAPI usvfsClearLibraryForceLoads()
{
  auto runtime = activeRuntime();
  auto* ctx    = runtime ? runtime->activeContext() : nullptr;
  if (ctx == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return;
  }
  ctx->clearLibraryForceLoads();
}

VOID WINAPI usvfsPrintDebugInfo()
{
  auto runtime = activeRuntime();
  if (!runtime || runtime->activeContext() == nullptr) {
    SetLastError(ERROR_NOT_READY);
    return;
  }

  auto ctx                  = usvfs::HookContext::readAccess("usvfsPrintDebugInfo");
  const std::string shmName = ctx->redirectionTable().shmName();
  spdlog::get("usvfs")->warn("===== debug {} =====", shmName);
  void* buffer      = nullptr;
  size_t bufferSize = 0;
  ctx->redirectionTable().getBuffer(buffer, bufferSize);

  constexpr size_t kMaxDumpBytes = 64 * 1024;
  const size_t dumpSize          = std::min(bufferSize, kMaxDumpBytes);
  const auto* bytes              = reinterpret_cast<const unsigned char*>(buffer);

  std::ostringstream temp;
  for (size_t i = 0; i < dumpSize; ++i) {
    temp << std::hex << std::setfill('0') << std::setw(2)
         << static_cast<unsigned int>(bytes[i]) << " ";
    if ((i % 16) == 15) {
      spdlog::get("usvfs")->info("{}", temp.str());
      temp.str("");
      temp.clear();
    }
  }
  if (!temp.str().empty()) {
    spdlog::get("usvfs")->info("{}", temp.str());
  }
  if (bufferSize > kMaxDumpBytes) {
    spdlog::get("usvfs")->warn("... truncated debug dump ({} of {} bytes)", dumpSize,
                               bufferSize);
  }
  spdlog::get("usvfs")->warn("===== / debug {} =====", shmName);
}

const char* WINAPI usvfsVersionString()
{
  return USVFS_VERSION_STRING;
}

//
// DllMain
//

BOOL APIENTRY DllMain(HMODULE module, DWORD reasonForCall, LPVOID lpvReserved)
{
  switch (reasonForCall) {
  case DLL_PROCESS_ATTACH: {
    g_DllModule = module;
  } break;
  case DLL_PROCESS_DETACH: {
    // Skip acquiring CrashDumpHandler::m_Mutex during process termination.
    if (lpvReserved == nullptr) {
      usvfs::CrashDumpHandler::instance().uninstall();
    }
  } break;
  case DLL_THREAD_ATTACH: {
  } break;
  case DLL_THREAD_DETACH: {
  } break;
  }

  return TRUE;
}
