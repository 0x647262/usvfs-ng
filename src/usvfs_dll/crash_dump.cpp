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
#include "crash_dump.h"

#include <cstdio>
#include <cwchar>

#include <DbgHelp.h>
#include <Psapi.h>

#include <winapi.h>

namespace usvfs
{

namespace
{

constexpr DWORD kCppExceptionCode = 0xe06d7363;

using FuncMiniDumpWriteDump =
    BOOL(WINAPI*)(HANDLE process, DWORD pid, HANDLE file, MINIDUMP_TYPE dumpType,
                  const PMINIDUMP_EXCEPTION_INFORMATION exceptionParam,
                  const PMINIDUMP_USER_STREAM_INFORMATION userStreamParam,
                  const PMINIDUMP_CALLBACK_INFORMATION callbackParam);

}  // namespace

CrashDumpHandler& CrashDumpHandler::instance()
{
  static CrashDumpHandler s_Instance;
  return s_Instance;
}

CrashDumpHandler::~CrashDumpHandler()
{
  uninstall();
}

void CrashDumpHandler::copyDumpPathLocked(const std::wstring& dumpPath)
{
  wcsncpy_s(m_DumpPath, MAX_PATH, dumpPath.c_str(), _TRUNCATE);
}

void CrashDumpHandler::configure(HMODULE module, CrashDumpsType type,
                                 const std::wstring& dumpPath,
                                 SuspendHooksFn suspendHooks)
{
  m_SuspendHooks.store(suspendHooks, std::memory_order_release);
  std::lock_guard<std::mutex> lock(m_Mutex);
  m_Module.store(module, std::memory_order_release);
  m_DumpType.store(type, std::memory_order_release);
  copyDumpPathLocked(dumpPath);
}

void CrashDumpHandler::updateSettings(CrashDumpsType type, const std::wstring& dumpPath)
{
  std::lock_guard<std::mutex> lock(m_Mutex);
  m_DumpType.store(type, std::memory_order_release);
  copyDumpPathLocked(dumpPath);
}

bool CrashDumpHandler::install()
{
  std::lock_guard<std::mutex> lock(m_Mutex);
  if (m_HandlerHandle != nullptr) {
    return false;
  }
  if (m_DumpType.load(std::memory_order_acquire) == CrashDumpsType::None) {
    return false;
  }
  m_HandlerHandle = ::AddVectoredExceptionHandler(0, &vectoredExceptionHandler);
  return m_HandlerHandle != nullptr;
}

void CrashDumpHandler::uninstall()
{
  std::lock_guard<std::mutex> lock(m_Mutex);
  if (m_HandlerHandle != nullptr) {
    ::RemoveVectoredExceptionHandler(m_HandlerHandle);
    m_HandlerHandle = nullptr;
  }
}

std::wstring CrashDumpHandler::generateMiniDumpName(const wchar_t* dumpPath)
{
  if (dumpPath == nullptr || dumpPath[0] == L'\0') {
    return {};
  }

  const DWORD pid = ::GetCurrentProcessId();
  wchar_t pname[100]{};
  if (::GetModuleBaseNameW(::GetCurrentProcess(), nullptr, pname, _countof(pname)) ==
      0) {
    return {};
  }

  wchar_t dmpFile[MAX_PATH]{};
  int count = 0;
  _snwprintf_s(dmpFile, _TRUNCATE, L"%s\\%s-%lu.dmp", dumpPath, pname, pid);
  while (winapi::ex::wide::fileExists(dmpFile)) {
    if (++count > 99) {
      return {};
    }
    _snwprintf_s(dmpFile, _TRUNCATE, L"%s\\%s-%lu_%02d.dmp", dumpPath, pname, pid,
                 count);
  }
  return dmpFile;
}

int CrashDumpHandler::createMiniDumpImpl(PEXCEPTION_POINTERS exceptionPtrs,
                                         CrashDumpsType type, const wchar_t* dumpPath,
                                         HMODULE dbgDLL)
{
  // Avoid logging here on purpose: this runs from the VEH handler where the
  // logger may be locked or damaged, and it is also used by external crash handlers.
  winapi::ex::wide::createPath(dumpPath);

  const std::wstring dmpName = generateMiniDumpName(dumpPath);
  if (dmpName.empty()) {
    return 4;
  }

  const auto funcDump = reinterpret_cast<FuncMiniDumpWriteDump>(
      ::GetProcAddress(dbgDLL, "MiniDumpWriteDump"));
  if (!funcDump) {
    return 5;
  }

  HANDLE dumpFile = winapi::wide::createFile(dmpName)
                        .createAlways()
                        .access(GENERIC_WRITE)
                        .share(FILE_SHARE_WRITE)();
  if (dumpFile == INVALID_HANDLE_VALUE) {
    return 6;
  }

  DWORD dumpType = MiniDumpNormal | MiniDumpWithHandleData |
                   MiniDumpWithUnloadedModules | MiniDumpWithProcessThreadData;
  if (type == CrashDumpsType::Data) {
    dumpType |= MiniDumpWithDataSegs;
  }
  if (type == CrashDumpsType::Full) {
    dumpType |= MiniDumpWithFullMemory;
  }

  _MINIDUMP_EXCEPTION_INFORMATION exceptionInfo{};
  exceptionInfo.ThreadId          = ::GetCurrentThreadId();
  exceptionInfo.ExceptionPointers = exceptionPtrs;
  exceptionInfo.ClientPointers    = FALSE;

  const BOOL success = funcDump(::GetCurrentProcess(), ::GetCurrentProcessId(),
                                dumpFile, static_cast<MINIDUMP_TYPE>(dumpType),
                                &exceptionInfo, nullptr, nullptr);

  ::CloseHandle(dumpFile);
  return success ? 0 : 7;
}

int CrashDumpHandler::createMiniDump(PEXCEPTION_POINTERS exceptionPtrs,
                                     CrashDumpsType type, const wchar_t* dumpPath)
{
  if (type == CrashDumpsType::None) {
    return 0;
  }

  int res = 1;
  if (HMODULE dbgDLL = ::LoadLibraryW(L"dbghelp.dll")) {
    try {
      res = createMiniDumpImpl(exceptionPtrs, type, dumpPath, dbgDLL);
    } catch (...) {
      res = 2;
    }
    ::FreeLibrary(dbgDLL);
  }
  return res;
}

bool CrashDumpHandler::exceptionInModule(HMODULE module,
                                         PEXCEPTION_POINTERS exceptionPtrs)
{
  if (module == nullptr) {
    // Check defensively so crashes before module init still produce a dump.
    return true;
  }

  const std::pair<uintptr_t, uintptr_t> range = winapi::ex::getSectionRange(module);
  const uintptr_t exceptionAddress =
      reinterpret_cast<uintptr_t>(exceptionPtrs->ExceptionRecord->ExceptionAddress);

  return range.first <= exceptionAddress && exceptionAddress < range.second;
}

LONG WINAPI CrashDumpHandler::vectoredExceptionHandler(
    PEXCEPTION_POINTERS exceptionPtrs)
{
  // Do NOT log in the VEH handler: logging can re-fault or deadlock.
  if (exceptionPtrs == nullptr || exceptionPtrs->ExceptionRecord == nullptr) {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  const DWORD code = exceptionPtrs->ExceptionRecord->ExceptionCode;
  if (code < 0x80000000 || code == kCppExceptionCode) {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  CrashDumpHandler& self = instance();

  if (!exceptionInModule(self.m_Module.load(std::memory_order_acquire),
                         exceptionPtrs)) {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  // Prevent recursive dump generation if dump writing faults.
  bool expected = false;
  if (!self.m_InHandler.compare_exchange_strong(expected, true,
                                                std::memory_order_acq_rel)) {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  // Always suspend hooks lock-free even if another thread holds m_Mutex.
  if (SuspendHooksFn suspendHooks = self.m_SuspendHooks.load(std::memory_order_acquire)) {
    suspendHooks();
  }

  // Snapshot dump path without blocking if another thread holds the mutex.
  wchar_t dumpPathCopy[MAX_PATH]{};
  if (self.m_Mutex.try_lock()) {
    wcsncpy_s(dumpPathCopy, MAX_PATH, self.m_DumpPath, _TRUNCATE);
    self.m_Mutex.unlock();
  } else {
    wcsncpy_s(dumpPathCopy, MAX_PATH, self.m_DumpPath, _TRUNCATE);
  }

  createMiniDump(exceptionPtrs, self.m_DumpType.load(std::memory_order_acquire),
                 dumpPathCopy);

  self.m_InHandler.store(false, std::memory_order_release);
  return EXCEPTION_CONTINUE_SEARCH;
}

}  // namespace usvfs
