#pragma once

#include <list>
#include <string>
#include <unordered_map>
#include <vector>

#include "hook_engine.h"

namespace usvfs
{

// Concrete IHookEngine backed by Microsoft Detours (atomic batched transactions).
// Thread suspension (DetourUpdateThread) is deferred until commitTransaction()
// right before DetourTransactionCommit() so export resolution, container
// mutations, DetourAttach/Detach, and logging never run while threads are frozen.
class DetoursEngine final : public IHookEngine
{
public:
  DetoursEngine() = default;
  ~DetoursEngine() override;

  void beginBatch() override;
  void endBatch() override;
  bool install(const HookSpec& spec) override;
  bool remove(const char* functionName) override;
  void removeAll() override;
  LPVOID detour(const char* functionName) const override;
  void suspendForCrashDump() noexcept override;

private:
  struct InstalledEntry
  {
    std::string name;
    HMODULE usedModule{nullptr};
    LPVOID targetFunc{nullptr};
    LPVOID hookProc{nullptr};
    LPVOID* origPtr{nullptr};
    LPVOID localTarget{nullptr};  // Address-stable slot if spec.origPtr == nullptr
    LPVOID* ppTarget{nullptr};    // Persistent pointer slot passed to DetourAttach/Detach
    LPVOID restoreAddr{nullptr};
  };

  void resolveModules();
  LONG beginTransaction();
  LONG commitTransaction();
  void abortTransaction() noexcept;
  bool tryAttachAddress(LPVOID funcAddr, const HookSpec& spec, LPVOID* ppTarget,
                        LONG& outErr, LPVOID& outPrevValue);

  HMODULE m_Kernel32{nullptr};
  HMODULE m_KernelBase{nullptr};
  HMODULE m_Ntdll{nullptr};

  bool m_InBatch{false};
  bool m_TransactionOpen{false};
  bool m_Shutdown{false};
  std::vector<std::list<InstalledEntry>::iterator> m_PendingEntries;

  // std::list guarantees &entry.localTarget stays valid across insertions/erasures.
  std::list<InstalledEntry> m_Installed;
  std::unordered_map<std::string, std::list<InstalledEntry>::iterator> m_Index;
};

}  // namespace usvfs
