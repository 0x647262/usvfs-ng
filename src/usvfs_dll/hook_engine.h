#pragma once

#include <cstdint>

#include <windows_sane.h>

namespace usvfs
{

enum class HookModule : uint8_t
{
  KernelBaseOrKernel32,
  Ntdll,
};

struct HookSpec
{
  HookModule module;
  const char* functionName;
  LPVOID hookProc;
  LPVOID* origPtr;      // Optional: populated with detour address
  LPVOID rawFallback;   // Optional: restored to *origPtr upon removal
  bool (*condition)();  // Optional: hook installed only when returning true
};

class IHookEngine
{
public:
  virtual ~IHookEngine() = default;

  virtual void beginBatch()                             = 0;
  virtual void endBatch()                               = 0;
  virtual bool install(const HookSpec& spec)            = 0;
  virtual bool remove(const char* functionName)         = 0;
  virtual void removeAll()                              = 0;
  virtual LPVOID detour(const char* functionName) const = 0;
  virtual void suspendForCrashDump() noexcept           = 0;
};

}  // namespace usvfs
