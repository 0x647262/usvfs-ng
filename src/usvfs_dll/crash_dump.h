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
#pragma once

#include <atomic>
#include <mutex>
#include <string>

#include <usvfsparameters.h>
#include <windows_sane.h>

namespace usvfs
{

/**
 * @brief Encapsulates Vectored Exception Handler (VEH) registration and
 *        minidump generation for faults originating inside the usvfs DLL.
 *
 * Hook suspension is injected via a callback so this component has no direct
 * dependency on HookLib::TrampolinePool (eliminating the UB null-reference
 * check `if (&TrampolinePool::instance())`).
 */
class CrashDumpHandler
{
public:
  using SuspendHooksFn = void (*)() noexcept;

  CrashDumpHandler() = default;
  ~CrashDumpHandler();

  CrashDumpHandler(const CrashDumpHandler&)            = delete;
  CrashDumpHandler& operator=(const CrashDumpHandler&) = delete;

  /**
   * @brief Configures module handle, dump settings, and optional callback to
   *        suspend hooks before writing a minidump.
   */
  void configure(HMODULE module, CrashDumpsType type, const std::wstring& dumpPath,
                 SuspendHooksFn suspendHooks = nullptr);

  /**
   * @brief Updates dump type and output directory at runtime.
   */
  void updateSettings(CrashDumpsType type, const std::wstring& dumpPath);

  /**
   * @brief Registers the vectored exception handler if dump type != None and
   *        no handler is currently installed.
   * @return true if newly installed, false otherwise.
   */
  bool install();

  /**
   * @brief Unregisters the vectored exception handler if installed.
   */
  void uninstall();

  bool isInstalled() const noexcept { return m_HandlerHandle != nullptr; }

  /**
   * @brief Writes a minidump directly (matches usvfsCreateMiniDump semantics).
   */
  static int createMiniDump(PEXCEPTION_POINTERS exceptionPtrs, CrashDumpsType type,
                            const wchar_t* dumpPath);

  /**
   * @brief Builds an unused minidump file path in `dumpPath`.
   */
  static std::wstring generateMiniDumpName(const wchar_t* dumpPath);

  /**
   * @brief Process-wide instance invoked by the static VEH callback.
   */
  static CrashDumpHandler& instance();

private:
  static LONG WINAPI vectoredExceptionHandler(PEXCEPTION_POINTERS exceptionPtrs);
  static bool exceptionInModule(HMODULE module, PEXCEPTION_POINTERS exceptionPtrs);
  static int createMiniDumpImpl(PEXCEPTION_POINTERS exceptionPtrs, CrashDumpsType type,
                                const wchar_t* dumpPath, HMODULE dbgDLL);
  void copyDumpPathLocked(const std::wstring& dumpPath);

  std::atomic<HMODULE> m_Module{nullptr};
  PVOID m_HandlerHandle{nullptr};
  std::atomic<CrashDumpsType> m_DumpType{CrashDumpsType::None};
  std::atomic<bool> m_InHandler{false};

  std::mutex m_Mutex;
  wchar_t m_DumpPath[MAX_PATH]{};
  // Stored as a lock-free function pointer so VEH can ALWAYS suspend hooks
  // even if m_Mutex.try_lock() fails.
  std::atomic<SuspendHooksFn> m_SuspendHooks{nullptr};
};

}  // namespace usvfs
