#include "detours_engine.h"

#include <cstdlib>
#include <cstring>

#include <boost/assert.hpp>

#include <TlHelp32.h>
#include <detours/detours.h>

#include <exceptionex.h>
#include <logging.h>
#include <ntdll_declarations.h>
#include <winapi.h>

#include "hookcallcontext.h"

namespace usvfs
{

namespace
{

  using NtGetNextThread_t = NTSTATUS(NTAPI*)(HANDLE ProcessHandle, HANDLE ThreadHandle,
                                             ACCESS_MASK DesiredAccess,
                                             ULONG HandleAttributes, ULONG Flags,
                                             PHANDLE NewThreadHandle);

  constexpr int kMaxForwardDepth        = 8;
  constexpr size_t kMaxSuspendedThreads = 1024;

  // Resolves an exported function directly from the PE export directory so IAT/EAT
  // hooks on GetProcAddress cannot interfere. Never calls LoadLibraryA (avoids
  // loader-lock deadlocks and module refcount leaks).
  FARPROC resolveExportAddress(HMODULE module, LPCSTR functionName, int depth = 0)
  {
    if (module == nullptr || functionName == nullptr || depth > kMaxForwardDepth) {
      return nullptr;
    }

    auto* base      = reinterpret_cast<LPBYTE>(module);
    auto* dosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
      return nullptr;
    }

    auto* ntHeaders = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
      return nullptr;
    }

    const auto& optionalHeader = ntHeaders->OptionalHeader;
    if (optionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
      return nullptr;
    }

    const auto& exportDataDir =
        optionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exportDataDir.VirtualAddress == 0 || exportDataDir.Size == 0) {
      return nullptr;
    }

    auto* exportDir =
        reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(base + exportDataDir.VirtualAddress);
    const auto* names =
        reinterpret_cast<const ULONG*>(base + exportDir->AddressOfNames);
    const auto* ordinals =
        reinterpret_cast<const USHORT*>(base + exportDir->AddressOfNameOrdinals);
    const auto* functions =
        reinterpret_cast<const ULONG*>(base + exportDir->AddressOfFunctions);

    for (DWORD i = 0; i < exportDir->NumberOfNames; ++i) {
      const char* curName = reinterpret_cast<const char*>(base + names[i]);
      if (std::strcmp(functionName, curName) == 0) {
        const ULONG funcRva = functions[ordinals[i]];
        if (funcRva >= exportDataDir.VirtualAddress &&
            funcRva < exportDataDir.VirtualAddress + exportDataDir.Size) {
          char* forwardStr = _strdup(reinterpret_cast<const char*>(base + funcRva));
          if (forwardStr == nullptr) {
            break;
          }
          ON_BLOCK_EXIT([forwardStr]() {
            std::free(forwardStr);
          });

          char* dot = std::strchr(forwardStr, '.');
          if (dot == nullptr) {
            break;
          }
          *dot                    = '\0';
          const char* forwardFunc = dot + 1;

          if (HMODULE forwardMod = ::GetModuleHandleA(forwardStr)) {
            if (FARPROC resolved =
                    resolveExportAddress(forwardMod, forwardFunc, depth + 1)) {
              return resolved;
            }
          }
          // Do NOT call LoadLibraryA here (loader lock / leaked refcount).
          // Fall back directly to GetProcAddress (handles API-set forwarders).
          return ::GetProcAddress(module, functionName);
        }
        return reinterpret_cast<FARPROC>(base + funcRva);
      }
    }

    return ::GetProcAddress(module, functionName);
  }

  // Enumerates other threads in the current process into a fixed stack buffer
  // with zero heap allocation and zero logging.
  size_t collectOtherThreadsNoAlloc(HMODULE ntdll,
                                    HANDLE (&outThreads)[kMaxSuspendedThreads],
                                    HANDLE& outSnapshot) noexcept
  {
    const DWORD currentTid   = ::GetCurrentThreadId();
    const HANDLE currentProc = ::GetCurrentProcess();
    size_t count             = 0;
    outSnapshot              = INVALID_HANDLE_VALUE;

    NtGetNextThread_t pNtGetNextThread = nullptr;
    if (ntdll != nullptr) {
      pNtGetNextThread = reinterpret_cast<NtGetNextThread_t>(
          ::GetProcAddress(ntdll, "NtGetNextThread"));
    }

    if (pNtGetNextThread != nullptr) {
      constexpr ACCESS_MASK kThreadAccess = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                            THREAD_SET_CONTEXT |
                                            THREAD_QUERY_INFORMATION;
      HANDLE curThread                    = nullptr;
      HANDLE selfToClose                  = nullptr;
      while (count < kMaxSuspendedThreads) {
        HANDLE nextThread = nullptr;
        const NTSTATUS st =
            pNtGetNextThread(currentProc, curThread, kThreadAccess, 0, 0, &nextThread);
        if (selfToClose != nullptr) {
          ::CloseHandle(selfToClose);
          selfToClose = nullptr;
        }
        if (st < 0 || nextThread == nullptr) {
          break;
        }
        curThread = nextThread;
        if (::GetThreadId(nextThread) != currentTid) {
          outThreads[count++] = nextThread;
        } else {
          // Keep self handle alive until after the next NtGetNextThread call.
          selfToClose = nextThread;
        }
      }
      if (selfToClose != nullptr) {
        ::CloseHandle(selfToClose);
      }
      return count;
    }

    HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
      return 0;
    }
    outSnapshot = snapshot;

    const DWORD currentPid = ::GetCurrentProcessId();
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (::Thread32First(snapshot, &te)) {
      do {
        if (count >= kMaxSuspendedThreads) {
          break;
        }
        if (te.th32OwnerProcessID == currentPid && te.th32ThreadID != currentTid) {
          HANDLE hThread = ::OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                            THREAD_SET_CONTEXT,
                                        FALSE, te.th32ThreadID);
          if (hThread != nullptr) {
            outThreads[count++] = hThread;
          }
        }
      } while (::Thread32Next(snapshot, &te));
    }
    return count;
  }

}  // namespace

DetoursEngine::~DetoursEngine()
{
  if (m_TransactionOpen) {
    abortTransaction();
  }
  if (!m_Shutdown && !m_Installed.empty()) {
    removeAll();
  }
}

void DetoursEngine::resolveModules()
{
  m_Kernel32   = ::GetModuleHandleA("kernel32.dll");
  m_KernelBase = ::GetModuleHandleA("kernelbase.dll");
  m_Ntdll      = ::GetModuleHandleA("ntdll.dll");

  spdlog::get("usvfs")->debug("kernel32.dll at {0:x}",
                              reinterpret_cast<uintptr_t>(m_Kernel32));
  spdlog::get("usvfs")->debug("kernelbase.dll at {0:x}",
                              reinterpret_cast<uintptr_t>(m_KernelBase));
  spdlog::get("usvfs")->debug("ntdll.dll at {0:x}",
                              reinterpret_cast<uintptr_t>(m_Ntdll));
}

LONG DetoursEngine::beginTransaction()
{
  // Do NOT call DetourUpdateThread here: DetourUpdateThread suspends threads
  // immediately, which would deadlock on heap/loader/logger locks during setup.
  LONG err = DetourTransactionBegin();
  if (err != NO_ERROR) {
    return err;
  }
  m_TransactionOpen = true;
  return NO_ERROR;
}

LONG DetoursEngine::commitTransaction()
{
  // Freeze other threads ONLY for the minimal DetourTransactionCommit() window
  // using a fixed stack buffer (zero heap allocations, zero logging).
  HANDLE threads[kMaxSuspendedThreads]{};
  HANDLE snapshot          = INVALID_HANDLE_VALUE;
  const size_t threadCount = collectOtherThreadsNoAlloc(m_Ntdll, threads, snapshot);

  DetourUpdateThread(::GetCurrentThread());
  for (size_t i = 0; i < threadCount; ++i) {
    DetourUpdateThread(threads[i]);
  }

  const LONG err    = DetourTransactionCommit();
  m_TransactionOpen = false;

  // Close handles ONLY AFTER DetourTransactionCommit() has resumed all threads.
  for (size_t i = 0; i < threadCount; ++i) {
    ::CloseHandle(threads[i]);
  }
  if (snapshot != INVALID_HANDLE_VALUE) {
    ::CloseHandle(snapshot);
  }
  return err;
}

void DetoursEngine::abortTransaction() noexcept
{
  if (m_TransactionOpen) {
    DetourTransactionAbort();
    m_TransactionOpen = false;
  }
}

void DetoursEngine::beginBatch()
{
  g_HooksDisabled.store(true, std::memory_order_release);
  resolveModules();
  m_PendingEntries.clear();
  m_InBatch = true;

  const LONG err = beginTransaction();
  if (err != NO_ERROR) {
    spdlog::get("usvfs")->error("DetourTransactionBegin failed: {}", err);
  }
}

void DetoursEngine::endBatch()
{
  if (m_TransactionOpen) {
    const LONG err = commitTransaction();
    if (err != NO_ERROR) {
      spdlog::get("usvfs")->error("DetourTransactionCommit failed: {}", err);
      for (auto it : m_PendingEntries) {
        if (it->origPtr != nullptr && it->restoreAddr != nullptr) {
          *it->origPtr = it->restoreAddr;
        }
        m_Index.erase(it->name);
        m_Installed.erase(it);
      }
    } else {
      for (auto it : m_PendingEntries) {
        spdlog::get("usvfs")->info(
            "hooked {0} ({1}) in {2} via detours (trampoline {3})", it->name,
            it->targetFunc, winapi::ansi::getModuleFileName(it->usedModule),
            *it->ppTarget);
      }
    }
  }

  m_PendingEntries.clear();
  m_InBatch = false;
  g_HooksDisabled.store(false, std::memory_order_release);
  spdlog::get("usvfs")->debug("hooks installed");
}

bool DetoursEngine::tryAttachAddress(LPVOID funcAddr, const HookSpec& spec,
                                     LPVOID* ppTarget, LONG& outErr,
                                     LPVOID& outPrevValue)
{
  if (funcAddr == nullptr) {
    outErr = ERROR_PROC_NOT_FOUND;
    return false;
  }

  outPrevValue = *ppTarget;
  *ppTarget    = funcAddr;
  outErr       = DetourAttach(ppTarget, spec.hookProc);
  if (outErr != NO_ERROR) {
    *ppTarget = outPrevValue;
    return false;
  }
  return true;
}

bool DetoursEngine::install(const HookSpec& spec)
{
  if (spec.condition != nullptr && !spec.condition()) {
    return false;
  }

  BOOST_ASSERT(spec.hookProc != nullptr);

  if (m_Index.find(spec.functionName) != m_Index.end()) {
    spdlog::get("usvfs")->warn("hook {} already installed", spec.functionName);
    return false;
  }

  HMODULE module1 = nullptr;
  HMODULE module2 = nullptr;
  switch (spec.module) {
  case HookModule::KernelBaseOrKernel32:
    module1 = m_KernelBase;
    module2 = m_Kernel32;
    break;
  case HookModule::Ntdll:
    module1 = m_Ntdll;
    module2 = nullptr;
    break;
  }

  const bool singleTransaction = !m_InBatch;
  if (singleTransaction) {
    if (m_Kernel32 == nullptr && m_KernelBase == nullptr && m_Ntdll == nullptr) {
      resolveModules();
    }
    const LONG txErr = beginTransaction();
    if (txErr != NO_ERROR) {
      spdlog::get("usvfs")->error("DetourTransactionBegin failed for {0}: {1}",
                                  spec.functionName, txErr);
      return false;
    }
  } else if (!m_TransactionOpen) {
    spdlog::get("usvfs")->error("no open detours transaction for {}",
                                spec.functionName);
    return false;
  }

  InstalledEntry draft;
  draft.name     = spec.functionName;
  draft.hookProc = spec.hookProc;
  draft.origPtr  = spec.origPtr;

  auto it      = m_Installed.emplace(m_Installed.end(), std::move(draft));
  it->ppTarget = (spec.origPtr != nullptr) ? spec.origPtr : &it->localTarget;

  bool attached      = false;
  LONG err           = ERROR_PROC_NOT_FOUND;
  LPVOID funcAddr1   = nullptr;
  LPVOID funcAddr2   = nullptr;
  LPVOID chosenAddr  = nullptr;
  HMODULE usedModule = nullptr;
  LPVOID prevSlotVal = nullptr;

  if (module1 != nullptr) {
    funcAddr1 =
        reinterpret_cast<LPVOID>(resolveExportAddress(module1, spec.functionName));
    if (funcAddr1 != nullptr &&
        tryAttachAddress(funcAddr1, spec, it->ppTarget, err, prevSlotVal)) {
      attached   = true;
      chosenAddr = funcAddr1;
      usedModule = module1;
    }
  }

  if (!attached && module2 != nullptr) {
    funcAddr2 =
        reinterpret_cast<LPVOID>(resolveExportAddress(module2, spec.functionName));
    if (funcAddr2 != nullptr && funcAddr2 != funcAddr1 &&
        tryAttachAddress(funcAddr2, spec, it->ppTarget, err, prevSlotVal)) {
      attached   = true;
      chosenAddr = funcAddr2;
      usedModule = module2;
    }
  }

  if (!attached) {
    if (singleTransaction) {
      abortTransaction();
    }
    const LPVOID fallbackAddr = (funcAddr1 != nullptr) ? funcAddr1 : funcAddr2;
    if (spec.origPtr != nullptr && fallbackAddr != nullptr) {
      *spec.origPtr = fallbackAddr;
    }
    m_Installed.erase(it);
    spdlog::get("usvfs")->error("failed to hook {0} via detours: error {1}",
                                spec.functionName, err);
    return false;
  }

  it->usedModule  = usedModule;
  it->targetFunc  = chosenAddr;
  it->restoreAddr = (spec.rawFallback != nullptr) ? spec.rawFallback : chosenAddr;
  m_Index.emplace(it->name, it);

  if (singleTransaction) {
    const LONG commitErr = commitTransaction();
    if (commitErr != NO_ERROR) {
      if (it->origPtr != nullptr && it->restoreAddr != nullptr) {
        *it->origPtr = it->restoreAddr;
      }
      m_Index.erase(it->name);
      m_Installed.erase(it);
      spdlog::get("usvfs")->error("DetourTransactionCommit failed for {0}: {1}",
                                  spec.functionName, commitErr);
      return false;
    }
    spdlog::get("usvfs")->info(
        "hooked {0} ({1}) in {2} via detours (trampoline {3})", it->name,
        it->targetFunc, winapi::ansi::getModuleFileName(it->usedModule), *it->ppTarget);
  } else {
    m_PendingEntries.push_back(it);
  }

  return true;
}

bool DetoursEngine::remove(const char* functionName)
{
  auto idxIt = m_Index.find(functionName);
  if (idxIt == m_Index.end()) {
    spdlog::get("usvfs")->info("{} wasn't hooked", functionName);
    return false;
  }

  auto entryIt = idxIt->second;

  const LONG txErr = beginTransaction();
  if (txErr != NO_ERROR) {
    spdlog::get("usvfs")->critical("DetourTransactionBegin failed removing {0}: {1}",
                                   functionName, txErr);
    return false;
  }

  const LONG detachErr = DetourDetach(entryIt->ppTarget, entryIt->hookProc);
  if (detachErr != NO_ERROR) {
    abortTransaction();
    spdlog::get("usvfs")->critical("DetourDetach failed for {0}: {1}", functionName,
                                   detachErr);
    return false;
  }

  const LONG commitErr = commitTransaction();
  if (commitErr != NO_ERROR) {
    spdlog::get("usvfs")->critical("DetourTransactionCommit failed removing {0}: {1}",
                                   functionName, commitErr);
    return false;
  }

  if (entryIt->origPtr != nullptr && entryIt->restoreAddr != nullptr) {
    *entryIt->origPtr = entryIt->restoreAddr;
  }

  m_Index.erase(idxIt);
  m_Installed.erase(entryIt);
  spdlog::get("usvfs")->info("removed hook for {}", functionName);
  return true;
}

void DetoursEngine::removeAll()
{
  g_HooksDisabled.store(true, std::memory_order_release);
  m_Shutdown = true;

  if (m_Installed.empty()) {
    return;
  }

  const LONG txErr = beginTransaction();
  if (txErr != NO_ERROR) {
    spdlog::get("usvfs")->critical("DetourTransactionBegin failed in removeAll: {}",
                                   txErr);
    return;
  }

  std::vector<std::list<InstalledEntry>::iterator> detached;
  detached.reserve(m_Installed.size());
  for (auto it = m_Installed.begin(); it != m_Installed.end(); ++it) {
    const LONG detachErr = DetourDetach(it->ppTarget, it->hookProc);
    if (detachErr == NO_ERROR) {
      detached.push_back(it);
    } else {
      spdlog::get("usvfs")->critical("DetourDetach failed for {0}: {1}", it->name,
                                     detachErr);
    }
  }

  const LONG commitErr = commitTransaction();
  if (commitErr != NO_ERROR) {
    spdlog::get("usvfs")->critical("DetourTransactionCommit failed in removeAll: {}",
                                   commitErr);
    return;
  }

  // Erase ONLY entries that were actually detached.
  for (auto it : detached) {
    if (it->origPtr != nullptr && it->restoreAddr != nullptr) {
      *it->origPtr = it->restoreAddr;
    }
    spdlog::get("usvfs")->debug("removed hook {}", it->name);
    m_Index.erase(it->name);
    m_Installed.erase(it);
  }
}

LPVOID DetoursEngine::detour(const char* functionName) const
{
  auto idxIt = m_Index.find(functionName);
  if (idxIt != m_Index.end() && idxIt->second->ppTarget != nullptr) {
    return *idxIt->second->ppTarget;
  }
  return nullptr;
}

void DetoursEngine::suspendForCrashDump() noexcept
{
  g_HooksDisabled.store(true, std::memory_order_release);
}

}  // namespace usvfs
