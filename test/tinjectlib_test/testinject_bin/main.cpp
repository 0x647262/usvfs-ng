#include <string>
#include <string_view>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>

namespace
{

std::wstring getArgValue(int argc, wchar_t** argv, std::wstring_view prefix)
{
  for (int i = 1; i < argc; ++i) {
    const std::wstring_view arg(argv[i]);
    if (arg.starts_with(prefix)) {
      return std::wstring(arg.substr(prefix.size()));
    }
  }
  return {};
}

}  // namespace

int wmain(int argc, wchar_t** argv)
{
  const std::wstring readyEvent = getArgValue(argc, argv, L"--ready-event=");
  const std::wstring stopEvent  = getArgValue(argc, argv, L"--stop-event=");

  if (!readyEvent.empty()) {
    HANDLE hReady = ::OpenEventW(EVENT_MODIFY_STATE, FALSE, readyEvent.c_str());
    if (hReady != nullptr) {
      ::SetEvent(hReady);
      ::CloseHandle(hReady);
    }
  }

  if (!stopEvent.empty()) {
    HANDLE hStop = ::OpenEventW(SYNCHRONIZE, FALSE, stopEvent.c_str());
    if (hStop != nullptr) {
      ::WaitForSingleObject(hStop, 15000);
      ::CloseHandle(hStop);
    }
  }

  return 0;
}
