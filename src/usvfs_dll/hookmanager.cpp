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
#include "hookmanager.h"

#include <array>

#include "detours_engine.h"
#include "exceptionex.h"
#include "hookcallcontext.h"
#include "hooks/kernel32.h"
#include "hooks/ntdll.h"
#include "usvfs.h"
#include <VersionHelpers.h>
#include <logging.h>
#include <usvfsparameters.h>
#include <winapi.h>

namespace usvfs
{

namespace
{

  bool isWin8OrGreater()
  {
    return IsWindows8OrGreater();
  }

  template <typename FnPtr>
  LPVOID* origSlot(FnPtr& fn) noexcept
  {
    return reinterpret_cast<LPVOID*>(&fn);
  }

#define HOOK_SPEC_K32(name)                                                            \
  HookSpec                                                                             \
  {                                                                                    \
    HookModule::KernelBaseOrKernel32, #name, reinterpret_cast<LPVOID>(&hook_##name),   \
        origSlot(orig_##name), reinterpret_cast<LPVOID>(&::name), nullptr              \
  }

#define HOOK_SPEC_K32_OPT(name, origFn, cond)                                          \
  HookSpec                                                                             \
  {                                                                                    \
    HookModule::KernelBaseOrKernel32, #name, reinterpret_cast<LPVOID>(&hook_##name),   \
        origSlot(origFn), nullptr, cond                                                \
  }

#define HOOK_SPEC_NT(name)                                                             \
  HookSpec                                                                             \
  {                                                                                    \
    HookModule::Ntdll, #name, reinterpret_cast<LPVOID>(&hook_##name),                  \
        origSlot(orig_##name), nullptr, nullptr                                        \
  }

  // Declarative hook installation table (order preserved: LoadLibrary and
  // GetModuleFileName are installed last because usvfs uses them during init).
  //
  // Consolidated into the ntdll narrow waist:
  //   - GetFileAttributes[Ex][A/W] -> NtQueryAttributesFile / NtQueryFullAttributesFile
  //                                   / NtQueryInformationByName (with
  //                                   STATUS_OBJECT_PATH_NOT_FOUND -> NAME_NOT_FOUND)
  //   - SetFileAttributesW         -> NtOpenFile + NtSetInformationFile
  //   - DeleteFileW / RemoveDirW   -> NtDeleteFile + NtSetInformationFile(Disposition)
  //                                   + NtClose pending-delete
  // (Retired Win32 hook wrappers removed; all callers route through ntdll.)
  //
  // Kept at Win32 layer:
  //   - CreateDirectoryW: uses RerouteW::createOrNew + insertMapping(..., true) with
  //     fake-dir cleanup on virtual directory merges.
  //   - MoveFile*, CopyFile*, *PrivateProfile*, Get/SetCurrentDirectory*,
  //     GetFullPathName*, FindFirstFileExW, LoadLibraryEx*, GetModuleFileName*,
  //     CreateProcessInternalW, ExitProcess.
  const HookSpec kHookTable[] = {
      HOOK_SPEC_K32(CreateDirectoryW),
      HOOK_SPEC_K32(GetCurrentDirectoryA),
      HOOK_SPEC_K32(GetCurrentDirectoryW),
      HOOK_SPEC_K32(SetCurrentDirectoryA),
      HOOK_SPEC_K32(SetCurrentDirectoryW),

      HOOK_SPEC_K32(ExitProcess),
      HOOK_SPEC_K32_OPT(CreateProcessInternalW, CreateProcessInternalW, nullptr),

      HOOK_SPEC_K32(MoveFileA),
      HOOK_SPEC_K32(MoveFileW),
      HOOK_SPEC_K32(MoveFileExA),
      HOOK_SPEC_K32(MoveFileExW),
      HOOK_SPEC_K32(MoveFileWithProgressA),
      HOOK_SPEC_K32(MoveFileWithProgressW),

      HOOK_SPEC_K32(CopyFileExW),
      HOOK_SPEC_K32_OPT(CopyFile2, CopyFile2, &isWin8OrGreater),

      HOOK_SPEC_K32(GetPrivateProfileStringA),
      HOOK_SPEC_K32(GetPrivateProfileStringW),
      HOOK_SPEC_K32(GetPrivateProfileSectionA),
      HOOK_SPEC_K32(GetPrivateProfileSectionW),
      HOOK_SPEC_K32(WritePrivateProfileStringA),
      HOOK_SPEC_K32(WritePrivateProfileStringW),

      HOOK_SPEC_K32(GetFullPathNameA),
      HOOK_SPEC_K32(GetFullPathNameW),

      HOOK_SPEC_K32(FindFirstFileExW),

      HOOK_SPEC_NT(NtQueryFullAttributesFile),
      HOOK_SPEC_NT(NtQueryAttributesFile),
      HOOK_SPEC_NT(NtQueryDirectoryFile),
      HOOK_SPEC_NT(NtQueryDirectoryFileEx),
      HOOK_SPEC_NT(NtQueryObject),
      HOOK_SPEC_NT(NtQueryInformationFile),
      HOOK_SPEC_NT(NtQueryInformationByName),
      HOOK_SPEC_NT(NtSetInformationFile),
      HOOK_SPEC_NT(NtDeleteFile),
      HOOK_SPEC_NT(NtOpenFile),
      HOOK_SPEC_NT(NtCreateFile),
      HOOK_SPEC_NT(NtClose),
      HOOK_SPEC_NT(NtTerminateProcess),

      HOOK_SPEC_K32(LoadLibraryExA),
      HOOK_SPEC_K32(LoadLibraryExW),

      // Installed late because usvfs calls GetModuleFileName itself during
      // logging/init.
      HOOK_SPEC_K32(GetModuleFileNameA),
      HOOK_SPEC_K32(GetModuleFileNameW),
  };

#undef HOOK_SPEC_K32
#undef HOOK_SPEC_K32_OPT
#undef HOOK_SPEC_NT

}  // namespace

// --- HookManager ---

HookManager* HookManager::s_Instance = nullptr;

HookManager::HookManager(const usvfsParameters& params, HMODULE module,
                         std::unique_ptr<IHookEngine> engine)
    : m_Engine(engine ? std::move(engine) : std::make_unique<DetoursEngine>()),
      m_Context(params, module)
{
  if (s_Instance != nullptr) {
    throw std::runtime_error("singleton duplicate instantiation (HookManager)");
  }

  s_Instance = this;

  m_Context.registerProcess(::GetCurrentProcessId());
  spdlog::get("usvfs")->info("Process registered in shared process list : {}",
                             ::GetCurrentProcessId());

  winapi::ex::OSVersion version = winapi::ex::getOSVersion();
  spdlog::get("usvfs")->info(
      "Windows version {}.{}.{} sp {} platform {} ({})", version.major, version.minor,
      version.build, version.servicpack, version.platformid,
      shared::string_cast<std::string>(winapi::ex::wide::getWindowsBuildLab(true))
          .c_str());

  initHooks();

  if (params.debugMode) {
    while (!::IsDebuggerPresent()) {
      // wait for debugger to attach
      ::Sleep(100);
    }
  }
}

HookManager::~HookManager()
{
  spdlog::get("hooks")->debug("end hook of process {}", GetCurrentProcessId());
  removeHooks();
  s_Instance = nullptr;
  m_Context.unregisterCurrentProcess();
}

HookManager& HookManager::instance()
{
  if (s_Instance == nullptr) {
    throw std::runtime_error("singleton not instantiated");
  }

  return *s_Instance;
}

void HookManager::suspendForCrashDump() noexcept
{
  g_HooksDisabled.store(true, std::memory_order_release);
  if (s_Instance != nullptr && s_Instance->m_Engine != nullptr) {
    s_Instance->m_Engine->suspendForCrashDump();
  }
}

LPVOID HookManager::detour(const char* functionName)
{
  return m_Engine->detour(functionName);
}

void HookManager::removeHook(const std::string& functionName)
{
  m_Engine->remove(functionName.c_str());
}

void HookManager::initHooks()
{
  g_HooksDisabled.store(false, std::memory_order_release);
  m_Engine->beginBatch();
  for (const auto& spec : kHookTable) {
    m_Engine->install(spec);
  }
  m_Engine->endBatch();
}

void HookManager::removeHooks()
{
  m_Engine->removeAll();
}

}  // namespace usvfs
