#include "main.h"

namespace
{

// Loader-lock-safe named-event signaler (kernel32/ntdll only; no CRT IO or DLL loads).
void signalNamedEventFromEnv(LPCWSTR envVarName) noexcept
{
  WCHAR eventName[256]{};
  constexpr DWORD kCap = static_cast<DWORD>(sizeof(eventName) / sizeof(eventName[0]));
  const DWORD len      = ::GetEnvironmentVariableW(envVarName, eventName, kCap);
  if (len == 0 || len >= kCap) {
    return;
  }
  HANDLE hEvent = ::OpenEventW(EVENT_MODIFY_STATE, FALSE, eventName);
  if (hEvent != nullptr) {
    ::SetEvent(hEvent);
    ::CloseHandle(hEvent);
  }
}

}  // namespace

void __cdecl InitNoQuit(LPVOID, size_t)
{
  signalNamedEventFromEnv(L"USVFS_TEST_INIT_EVENT");
}

void __cdecl InitNoParam(LPVOID, size_t)
{
  ExitProcess(10001);
}

void __cdecl InitComplexParam(LPVOID userData, size_t)
{
  LPCWSTR string = (LPCWSTR)userData;
  if (wcscmp(string, L"magic_parameter") == 0) {
    ExitProcess(10002);
  } else {
    ExitProcess(20003);
  }
}

BOOL APIENTRY DllMain(HMODULE, DWORD reasonForCall, LPVOID)
{
  switch (reasonForCall) {
  case DLL_PROCESS_ATTACH: {
    signalNamedEventFromEnv(L"USVFS_TEST_LOAD_EVENT");
  } break;
  case DLL_PROCESS_DETACH: {
  } break;
  case DLL_THREAD_ATTACH: {
  } break;
  case DLL_THREAD_DETACH: {
  } break;
  }
  return TRUE;
}
