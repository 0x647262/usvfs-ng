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

#include "dllimport.h"
#include "process_hook_state.h"
#include "redirectiontree.h"
#include "semaphore.h"
#include "tree_container.h"
#include <directory_tree.h>
#include <exceptionex.h>
#include <usvfsparameters.h>
#include <usvfsparametersprivate.h>
#include <winapi.h>

namespace usvfs
{

class DLLEXPORT SharedParameters;

namespace detail
{
  HANDLE getSharedParametersMutex(std::string_view instanceName) noexcept;
}  // namespace detail

void prepareProcessExit();

/**
 * @brief context available to hooks. This is protected by a many-reader
 * single-writer mutex
 */
class HookContext
{

public:
  typedef std::unique_ptr<const HookContext, void (*)(const HookContext*)> ConstPtr;
  typedef std::unique_ptr<HookContext, void (*)(HookContext*)> Ptr;

public:
  HookContext(const usvfsParameters& params, HMODULE module);

  HookContext(const HookContext& reference) = delete;

  DLLEXPORT ~HookContext();

  HookContext& operator=(const HookContext& reference) = delete;

  static void remove(const char* instance);

  /**
   * @brief get read access to the context.
   * @return smart ptr to the context. mutex will automatically be released when
   * this leaves scope
   */
  static ConstPtr readAccess(const char* source);

  /**
   * @brief get write access to the context.
   * @return smart ptr to the context. mutex will automatically be released when
   * this leaves scope
   */
  static Ptr writeAccess(const char* source);

  /**
   * @return table containing file redirection information
   */
  RedirectionTreeContainer& redirectionTable() { return m_Tree; }

  /**
   * @return table containing file redirection information
   */
  const RedirectionTreeContainer& redirectionTable() const { return m_Tree; }

  RedirectionTreeContainer& inverseTable() { return m_InverseTree; }

  const RedirectionTreeContainer& inverseTable() const { return m_InverseTree; }

  /**
   * @return the parameters passed in on dll initialisation
   */
  usvfsParameters callParameters() const;

  /**
   * @return path to the calling library itself
   */
  std::wstring dllPath() const;

  /**
   * @brief access strongly-typed, self-synchronized per-process hook state.
   * Safe to mutate even via ConstPtr; individual registries manage their own locks.
   */
  ProcessHookState& processState() const noexcept { return m_ProcessState; }

  /**
   * @brief lightweight accessor for shutdown/NtClose fast paths that must not
   * acquire HookContext's lock or trigger SHM reassignment.
   */
  static ProcessHookState* tryProcessState() noexcept
  {
    return s_Instance != nullptr ? &s_Instance->m_ProcessState : nullptr;
  }

  void registerProcess(DWORD pid);
  void unregisterCurrentProcess();
  std::vector<DWORD> registeredProcesses() const;

  void blacklistExecutable(const std::wstring& executableName);
  void clearExecutableBlacklist();
  BOOL executableBlacklisted(LPCWSTR lpApplicationName, LPCWSTR lpCommandLine) const;

  void addSkipFileSuffix(const std::wstring& fileSuffix);
  void clearSkipFileSuffixes();
  std::vector<std::string> skipFileSuffixes() const;

  void addSkipDirectory(const std::wstring& directory);
  void clearSkipDirectories();
  std::vector<std::string> skipDirectories() const;

  void forceLoadLibrary(const std::wstring& processName,
                        const std::wstring& libraryPath);
  void clearLibraryForceLoads();
  std::vector<std::wstring> librariesToForceLoad(const std::wstring& processName);

  void setDebugParameters(LogLevel level, CrashDumpsType dumpType,
                          const std::string& dumpPath,
                          std::chrono::milliseconds delayProcess);

  void updateParameters() const;

  void registerDelayed(std::future<int> delayed);

  std::vector<std::future<int>>& delayed();

private:
  static void unlock(HookContext* instance);
  static void unlockShared(const HookContext* instance);

  SharedParameters* retrieveParameters(const usvfsParameters& params);

private:
  static HookContext* s_Instance;

  shared::SharedMemoryT m_ConfigurationSHM;
  SharedParameters* m_Parameters{nullptr};
  RedirectionTreeContainer m_Tree;
  RedirectionTreeContainer m_InverseTree;

  std::vector<std::future<int>> m_Futures;

  mutable ProcessHookState m_ProcessState;

  HMODULE m_DLLModule;

  mutable ReentrantSRWLock m_Mutex;
};

}  // namespace usvfs

extern "C" DLLEXPORT usvfs::HookContext* WINAPI
usvfsCreateHookContext(const usvfsParameters& params, HMODULE module);

class PreserveGetLastError
{
public:
  PreserveGetLastError() : m_err(GetLastError()) {}
  ~PreserveGetLastError() { SetLastError(m_err); }

private:
  DWORD m_err;
};

// set of macros. These ensure a call context is created but most of all these
// ensure exceptions are caught.

#define READ_CONTEXT() ::usvfs::HookContext::readAccess(__MYFUNC__)
#define WRITE_CONTEXT() ::usvfs::HookContext::writeAccess(__MYFUNC__)

#define PRE_REALCALL callContext.restoreLastError();
#define POST_REALCALL callContext.updateLastError();
