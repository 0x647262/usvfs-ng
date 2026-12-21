#include "kernel32.h"

#include "../hook_guard.h"
#include "../hookcallcontext.h"
#include "../hookcontext.h"
#include "../hookmanager.h"
#include "../maptracker.h"
#include "../vfs_mutation_service.h"
#include <formatters.h>
#include <inject.h>
#include <loghelpers.h>
#include <stringcast.h>
#include <stringutils.h>
#include <usvfs.h>
#include <winapi.h>
#include <winbase.h>

namespace ush = usvfs::shared;
using ush::CodePage;
using ush::string_cast;

namespace usvfs
{

decltype(&::GetCurrentDirectoryA) orig_GetCurrentDirectoryA = ::GetCurrentDirectoryA;
decltype(&::GetCurrentDirectoryW) orig_GetCurrentDirectoryW = ::GetCurrentDirectoryW;
decltype(&::SetCurrentDirectoryA) orig_SetCurrentDirectoryA = ::SetCurrentDirectoryA;
decltype(&::SetCurrentDirectoryW) orig_SetCurrentDirectoryW = ::SetCurrentDirectoryW;

decltype(&::GetFullPathNameA) orig_GetFullPathNameA = ::GetFullPathNameA;
decltype(&::GetFullPathNameW) orig_GetFullPathNameW = ::GetFullPathNameW;

decltype(&::CreateDirectoryW) orig_CreateDirectoryW = ::CreateDirectoryW;

decltype(&::MoveFileA) orig_MoveFileA                         = ::MoveFileA;
decltype(&::MoveFileW) orig_MoveFileW                         = ::MoveFileW;
decltype(&::MoveFileExA) orig_MoveFileExA                     = ::MoveFileExA;
decltype(&::MoveFileExW) orig_MoveFileExW                     = ::MoveFileExW;
decltype(&::MoveFileWithProgressA) orig_MoveFileWithProgressA = ::MoveFileWithProgressA;
decltype(&::MoveFileWithProgressW) orig_MoveFileWithProgressW = ::MoveFileWithProgressW;

decltype(&::CopyFileExW) orig_CopyFileExW = ::CopyFileExW;

decltype(&::LoadLibraryExA) orig_LoadLibraryExA = ::LoadLibraryExA;
decltype(&::LoadLibraryExW) orig_LoadLibraryExW = ::LoadLibraryExW;

decltype(&::GetModuleFileNameA) orig_GetModuleFileNameA = ::GetModuleFileNameA;
decltype(&::GetModuleFileNameW) orig_GetModuleFileNameW = ::GetModuleFileNameW;

decltype(&::FindFirstFileExW) orig_FindFirstFileExW = ::FindFirstFileExW;

decltype(&::GetPrivateProfileStringA) orig_GetPrivateProfileStringA =
    ::GetPrivateProfileStringA;
decltype(&::GetPrivateProfileStringW) orig_GetPrivateProfileStringW =
    ::GetPrivateProfileStringW;
decltype(&::GetPrivateProfileSectionA) orig_GetPrivateProfileSectionA =
    ::GetPrivateProfileSectionA;
decltype(&::GetPrivateProfileSectionW) orig_GetPrivateProfileSectionW =
    ::GetPrivateProfileSectionW;
decltype(&::WritePrivateProfileStringA) orig_WritePrivateProfileStringA =
    ::WritePrivateProfileStringA;
decltype(&::WritePrivateProfileStringW) orig_WritePrivateProfileStringW =
    ::WritePrivateProfileStringW;

decltype(&::ExitProcess) orig_ExitProcess = ::ExitProcess;

BOOL(WINAPI* CreateProcessInternalW)(
    LPVOID token, LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation, LPVOID newToken) = nullptr;

HRESULT(WINAPI* CopyFile2)(PCWSTR pwszExistingFileName, PCWSTR pwszNewFileName,
                           COPYFILE2_EXTENDED_PARAMETERS* pExtendedParameters) =
    nullptr;

}  // namespace usvfs

namespace
{

template <typename CharT, typename RawFn>
DWORD getModuleFileNameImpl(HMODULE hModule, CharT* lpFilename, DWORD nSize,
                            RawFn rawFn, usvfs::HookCallContext& callContext)
{
  PRE_REALCALL
  DWORD res = rawFn(hModule, lpFilename, nSize);
  POST_REALCALL

  if (res == 0) {
    return res;
  }

  std::vector<CharT> buf;
  DWORD fullRes  = res;
  size_t bufSize = nSize;
  while (fullRes == bufSize) {
    bufSize = std::max(static_cast<size_t>(MAX_PATH), bufSize * 2);
    buf.resize(bufSize);
    fullRes = rawFn(hModule, buf.data(), static_cast<DWORD>(bufSize));
  }

  const CharT* sourcePath = buf.empty() ? lpFilename : buf.data();
  std::wstring widePath;
  if constexpr (std::is_same_v<CharT, char>) {
    widePath = ush::string_cast<std::wstring>(sourcePath);
  } else {
    widePath = sourcePath;
  }

  usvfs::RerouteW reroute =
      usvfs::RerouteW::create(READ_CONTEXT(), callContext, widePath.c_str(), true);
  if (reroute.wasRerouted()) {
    if constexpr (std::is_same_v<CharT, char>) {
      const std::string narrow = ush::string_cast<std::string>(reroute.fileName());
      DWORD reroutedSize       = static_cast<DWORD>(narrow.size());
      if (reroutedSize >= nSize) {
        reroutedSize = nSize > 0 ? nSize - 1 : 0;
        callContext.updateLastError(ERROR_INSUFFICIENT_BUFFER);
        res = nSize;
      } else {
        if (callContext.lastError() == ERROR_INSUFFICIENT_BUFFER) {
          callContext.updateLastError(ERROR_SUCCESS);
        }
        res = reroutedSize;
      }

      if (nSize > 0) {
        std::memcpy(lpFilename, narrow.c_str(), reroutedSize);
        lpFilename[reroutedSize] = '\0';
      }
    } else {
      DWORD reroutedSize = static_cast<DWORD>(wcslen(reroute.fileName()));
      if (reroutedSize >= nSize) {
        reroutedSize = nSize > 0 ? nSize - 1 : 0;
        callContext.updateLastError(ERROR_INSUFFICIENT_BUFFER);
        res = nSize;
      } else {
        if (callContext.lastError() == ERROR_INSUFFICIENT_BUFFER) {
          callContext.updateLastError(ERROR_SUCCESS);
        }
        res = reroutedSize;
      }

      if (nSize > 0) {
        std::memcpy(lpFilename, reroute.fileName(), reroutedSize * sizeof(CharT));
        lpFilename[reroutedSize] = L'\0';
      }
    }

    LOG_CALL()
        .PARAM(hModule)
        .addParam("lpFilename",
                  static_cast<const CharT*>(res != 0UL ? lpFilename : nullptr))
        .PARAM(nSize)
        .PARAM(res)
        .PARAM(callContext.lastError());
  }

  return res;
}

std::wstring resolveIniLookupPath(LPCWSTR lpFileName)
{
  if (lpFileName == nullptr || lpFileName[0] == L'\0') {
    return {};
  }
  const std::wstring_view view(lpFileName);
  // Bare INI filenames (no '\', '/', or ':' — preserving drive-relative "C:foo.ini")
  // resolve relative to the Windows directory, not the current working directory.
  if (view.find_first_of(L"\\/:") == std::wstring_view::npos) {
    WCHAR stackWinDir[MAX_PATH]{};
    const UINT len = ::GetWindowsDirectoryW(stackWinDir, MAX_PATH);
    std::wstring dir;
    if (len > 0 && len < MAX_PATH) {
      dir.assign(stackWinDir, len);
    } else if (len >= MAX_PATH) {
      dir.resize(len + 1);
      const UINT copied = ::GetWindowsDirectoryW(dir.data(), len + 1);
      if (copied > 0 && copied <= len) {
        dir.resize(copied);
      } else {
        dir.clear();
      }
    }
    if (!dir.empty()) {
      if (dir.back() != L'\\' && dir.back() != L'/') {
        dir.push_back(L'\\');
      }
      dir.append(view);
      return dir;
    }
  }
  return std::wstring(view);
}

bool wideToAnsiSafeForWin32(LPCWSTR widePath, std::string& outNarrow)
{
  outNarrow.clear();
  if (widePath == nullptr || widePath[0] == L'\0') {
    return true;
  }
  const UINT cp   = ::AreFileApisANSI() ? ::GetACP() : ::GetOEMCP();
  auto tryConvert = [cp](LPCWSTR src, BOOL& usedDefault) -> std::string {
    usedDefault = FALSE;
    // WideCharToMultiByte rejects non-null lpUsedDefaultChar when cp == CP_UTF8.
    BOOL* pUsedDefault = (cp == CP_UTF8) ? nullptr : &usedDefault;
    const int needed =
        ::WideCharToMultiByte(cp, 0, src, -1, nullptr, 0, nullptr, pUsedDefault);
    if (needed <= 1) {
      return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    usedDefault       = FALSE;
    const int written = ::WideCharToMultiByte(cp, 0, src, -1, out.data(), needed,
                                              nullptr, pUsedDefault);
    if (written <= 1) {
      return {};
    }
    out.resize(static_cast<size_t>(written - 1));
    return out;
  };

  BOOL usedDefault   = FALSE;
  std::string narrow = tryConvert(widePath, usedDefault);
  if (!usedDefault && !narrow.empty()) {
    outNarrow = std::move(narrow);
    return true;
  }

  auto tryShortPath = [&](LPCWSTR candidate) -> bool {
    WCHAR stackShort[MAX_PATH]{};
    const DWORD shortLen = ::GetShortPathNameW(candidate, stackShort, MAX_PATH);
    std::wstring shortW;
    if (shortLen > 0 && shortLen < MAX_PATH) {
      shortW.assign(stackShort, shortLen);
    } else if (shortLen >= MAX_PATH) {
      shortW.resize(static_cast<size_t>(shortLen) + 1);
      const DWORD copied = ::GetShortPathNameW(candidate, shortW.data(), shortLen + 1);
      if (copied > 0 && copied <= shortLen) {
        shortW.resize(copied);
      } else {
        shortW.clear();
      }
    }
    if (shortW.empty()) {
      return false;
    }
    BOOL shortUsedDefault   = FALSE;
    std::string shortNarrow = tryConvert(shortW.c_str(), shortUsedDefault);
    if (!shortUsedDefault && !shortNarrow.empty()) {
      outNarrow = std::move(shortNarrow);
      return true;
    }
    return false;
  };

  // Non-representable Unicode characters: try ASCII 8.3 short path directly.
  if (tryShortPath(widePath)) {
    return true;
  }

  // New non-existent file (e.g., WritePrivateProfileStringA in Overwrite):
  // shorten the existing parent directory and append the leaf filename.
  const std::wstring_view fullView(widePath);
  const size_t sep = fullView.find_last_of(L"\\/");
  if (sep != std::wstring_view::npos && sep > 0 && sep + 1 < fullView.size()) {
    const std::wstring parentW(fullView.substr(0, sep));
    const std::wstring leafW(fullView.substr(sep + 1));
    std::string shortParent;
    if (tryShortPath(parentW.c_str())) {
      shortParent            = std::move(outNarrow);
      BOOL leafUsedDefault   = FALSE;
      std::string leafNarrow = tryConvert(leafW.c_str(), leafUsedDefault);
      if (!leafUsedDefault && !leafNarrow.empty()) {
        if (!shortParent.empty() && shortParent.back() != '\\') {
          shortParent.push_back('\\');
        }
        shortParent.append(leafNarrow);
        outNarrow = std::move(shortParent);
        return true;
      }
    }
  }

  // Lossy (e.g., volume has 8.3 short names disabled): caller falls back to *W API.
  outNarrow = std::move(narrow);
  return false;
}

std::wstring ansiToWideOpt(LPCSTR s)
{
  return s != nullptr ? ush::string_cast<std::wstring>(s, ush::CodePage::LOCAL)
                      : std::wstring{};
}

// Converts a single- or double-NUL-terminated wide result buffer from
// GetPrivateProfileStringW / GetPrivateProfileSectionW back to ANSI.
DWORD copyWideIniResultToAnsi(const std::wstring& wideOut, DWORD wideChars,
                              bool doubleNull, LPSTR lpReturnedString, DWORD nSize)
{
  if (lpReturnedString == nullptr || nSize == 0) {
    return 0;
  }
  const UINT cp = ::AreFileApisANSI() ? ::GetACP() : ::GetOEMCP();
  if (!doubleNull) {
    if (wideChars == 0) {
      lpReturnedString[0] = '\0';
      return 0;
    }
    const int needed =
        ::WideCharToMultiByte(cp, 0, wideOut.data(), static_cast<int>(wideChars),
                              nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
      lpReturnedString[0] = '\0';
      return 0;
    }
    std::string narrow(static_cast<size_t>(needed), '\0');
    const int written =
        ::WideCharToMultiByte(cp, 0, wideOut.data(), static_cast<int>(wideChars),
                              narrow.data(), needed, nullptr, nullptr);
    const size_t avail = static_cast<size_t>(nSize - 1);
    const size_t copy = std::min(avail, static_cast<size_t>(written > 0 ? written : 0));
    if (copy > 0) {
      std::memcpy(lpReturnedString, narrow.data(), copy);
    }
    lpReturnedString[copy] = '\0';
    return static_cast<DWORD>(copy);
  }

  // Double-NUL-terminated multi-string (section/key enumeration).
  if (nSize <= 2) {
    if (nSize == 2) {
      lpReturnedString[0] = '\0';
      lpReturnedString[1] = '\0';
    } else {
      lpReturnedString[0] = '\0';
    }
    return 0;
  }
  const size_t maxPayload = static_cast<size_t>(nSize - 2);
  size_t outPos           = 0;
  size_t inPos            = 0;
  while (inPos < wideChars) {
    size_t end = inPos;
    while (end < wideChars && wideOut[end] != L'\0') {
      ++end;
    }
    const size_t segLen = end - inPos;
    if (segLen > 0) {
      const int needed =
          ::WideCharToMultiByte(cp, 0, wideOut.data() + inPos, static_cast<int>(segLen),
                                nullptr, 0, nullptr, nullptr);
      if (needed > 0) {
        std::string seg(static_cast<size_t>(needed), '\0');
        ::WideCharToMultiByte(cp, 0, wideOut.data() + inPos, static_cast<int>(segLen),
                              seg.data(), needed, nullptr, nullptr);
        const size_t remain = maxPayload > outPos ? maxPayload - outPos : 0;
        if (remain == 0) {
          break;
        }
        const size_t take = std::min(remain, seg.size());
        std::memcpy(lpReturnedString + outPos, seg.data(), take);
        outPos += take;
        if (outPos < maxPayload) {
          lpReturnedString[outPos++] = '\0';
        }
      }
    }
    inPos = end + 1;
  }
  lpReturnedString[outPos]     = '\0';
  lpReturnedString[outPos + 1] = '\0';
  return static_cast<DWORD>(outPos);
}

template <typename CharT, typename RawFn, typename WideFallbackFn>
DWORD getPrivateProfileImpl(const CharT* lpFileName, RawFn&& rawFn,
                            WideFallbackFn&& wideFallbackFn,
                            usvfs::HookCallContext& callContext, const CharT* lpAppName,
                            const CharT* lpKeyName)
{
  std::wstring wideFile;
  if constexpr (std::is_same_v<CharT, char>) {
    wideFile = ush::string_cast<std::wstring>(lpFileName, ush::CodePage::LOCAL);
  } else {
    wideFile = lpFileName;
  }
  const std::wstring resolvedLookup = resolveIniLookupPath(wideFile.c_str());

  usvfs::RerouteW reroute =
      usvfs::RerouteW::create(READ_CONTEXT(), callContext, resolvedLookup.c_str());

  DWORD res = 0;
  PRE_REALCALL
  if (!reroute.wasRerouted()) {
    // Pass original lpFileName untouched to preserve Windows IniFileMapping.
    res = rawFn(lpFileName);
  } else if constexpr (std::is_same_v<CharT, char>) {
    std::string narrowTarget;
    if (wideToAnsiSafeForWin32(reroute.fileName(), narrowTarget)) {
      res = rawFn(narrowTarget.c_str());
    } else {
      res = wideFallbackFn(reroute.fileName());
    }
  } else {
    res = rawFn(reroute.fileName());
  }
  POST_REALCALL

  if (reroute.wasRerouted()) {
    LOG_CALL()
        .PARAM(lpAppName)
        .PARAM(lpKeyName)
        .PARAM(lpFileName)
        .PARAM(reroute.fileName())
        .PARAMHEX(res)
        .PARAM(callContext.lastError());
  }

  return res;
}

template <typename CharT, typename RawFn, typename WideFallbackFn>
BOOL writePrivateProfileStringImpl(const CharT* lpAppName, const CharT* lpKeyName,
                                   const CharT* lpString, const CharT* lpFileName,
                                   const char* hookName, RawFn&& rawFn,
                                   WideFallbackFn&& wideFallbackFn,
                                   usvfs::HookCallContext& callContext)
{
  std::wstring wideFile;
  if constexpr (std::is_same_v<CharT, char>) {
    wideFile = ush::string_cast<std::wstring>(lpFileName, ush::CodePage::LOCAL);
  } else {
    wideFile = lpFileName;
  }
  const std::wstring resolvedLookup = resolveIniLookupPath(wideFile.c_str());

  // Flush-cache call (all three params null): use read-only reroute so we never
  // create spurious fake directories in Overwrite.
  const bool isCacheFlush =
      (lpAppName == nullptr && lpKeyName == nullptr && lpString == nullptr);
  if (isCacheFlush) {
    usvfs::RerouteW reroute =
        usvfs::RerouteW::create(READ_CONTEXT(), callContext, resolvedLookup.c_str());
    BOOL res = FALSE;
    PRE_REALCALL
    if (!reroute.wasRerouted()) {
      res = rawFn(lpFileName);
    } else if constexpr (std::is_same_v<CharT, char>) {
      std::string narrowTarget;
      if (wideToAnsiSafeForWin32(reroute.fileName(), narrowTarget)) {
        res = rawFn(narrowTarget.c_str());
      } else {
        res = wideFallbackFn(reroute.fileName());
      }
    } else {
      res = rawFn(reroute.fileName());
    }
    POST_REALCALL
    return res;
  }

  usvfs::CreateRerouter reroute;
  if (!reroute.rerouteNew(READ_CONTEXT(), callContext, resolvedLookup.c_str(), true,
                          hookName)) {
    return FALSE;
  }

  BOOL res = FALSE;
  PRE_REALCALL
  if (!reroute.wasRerouted()) {
    res = rawFn(lpFileName);
  } else if constexpr (std::is_same_v<CharT, char>) {
    std::string narrowTarget;
    if (wideToAnsiSafeForWin32(reroute.fileName(), narrowTarget)) {
      res = rawFn(narrowTarget.c_str());
    } else {
      res = wideFallbackFn(reroute.fileName());
    }
  } else {
    res = rawFn(reroute.fileName());
  }
  POST_REALCALL

  if (res) {
    callContext.updateLastError(ERROR_SUCCESS);
  } else {
    reroute.updateResult(callContext, false);
  }

  if (res && reroute.newReroute()) {
    reroute.insertMapping(WRITE_CONTEXT());
  }

  if (reroute.wasRerouted() || reroute.changedError()) {
    LOG_CALL()
        .PARAM(lpAppName)
        .PARAM(lpKeyName)
        .PARAM(lpFileName)
        .PARAM(reroute.fileName())
        .PARAMHEX(res)
        .PARAM(reroute.originalError())
        .PARAM(callContext.lastError());
  }

  return res;
}

inline std::wstring toOptionalWide(LPCSTR s)
{
  return s != nullptr ? ush::string_cast<std::wstring>(s) : std::wstring();
}

}  // namespace

HMODULE WINAPI usvfs::hook_LoadLibraryExA(LPCSTR lpFileName, HANDLE hFile,
                                          DWORD dwFlags)
{
  auto bypass = [&]() {
    return orig_LoadLibraryExA(lpFileName, hFile, dwFlags);
  };
  if (lpFileName == nullptr ||
      detail::isHookBypassed<MutExHookGroup::LOAD_LIBRARY, HookId::LoadLibraryExA>()) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::NO_GROUP, HookId::LoadLibraryExA>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> HMODULE {
        const std::wstring fileName = ush::string_cast<std::wstring>(lpFileName);
        PRE_REALCALL
        HMODULE res = LoadLibraryExW(fileName.c_str(), hFile, dwFlags);
        POST_REALCALL
        return res;
      });
}

HMODULE WINAPI usvfs::hook_LoadLibraryExW(LPCWSTR lpFileName, HANDLE hFile,
                                          DWORD dwFlags)
{
  return executeWin32Hook<MutExHookGroup::LOAD_LIBRARY, HookId::LoadLibraryExW>(
      __MYFUNC__,
      [&]() {
        return orig_LoadLibraryExW(lpFileName, hFile, dwFlags);
      },
      [&](HookCallContext& callContext) -> HMODULE {
        RerouteW reroute = RerouteW::create(READ_CONTEXT(), callContext, lpFileName);
        PRE_REALCALL
        HMODULE res = orig_LoadLibraryExW(reroute.fileName(), hFile, dwFlags);
        POST_REALCALL

        if (reroute.wasRerouted()) {
          LOG_CALL()
              .PARAM(lpFileName)
              .PARAM(reroute.fileName())
              .PARAM(res)
              .PARAM(callContext.lastError());
        }
        return res;
      });
}

BOOL WINAPI usvfs::hook_CreateProcessInternalW(
    LPVOID token, LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation, LPVOID newToken)
{
  auto bypass = [&]() {
    return CreateProcessInternalW(
        token, lpApplicationName, lpCommandLine, lpProcessAttributes,
        lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment,
        lpCurrentDirectory, lpStartupInfo, lpProcessInformation, newToken);
  };

  return executeWin32Hook<MutExHookGroup::CREATE_PROCESS,
                          HookId::CreateProcessInternalW>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> BOOL {
        BOOL susp = dwCreationFlags & CREATE_SUSPENDED;
        dwCreationFlags |= CREATE_SUSPENDED;

        RerouteW applicationReroute;
        RerouteW cmdReroute;
        RerouteW cwdReroute;
        LPWSTR cend = nullptr;

        std::wstring dllPath;
        usvfsParameters callParameters;

        {
          auto context = READ_CONTEXT();

          if (RerouteW::interestingPath(lpCommandLine)) {
            const std::wstring_view cmdView(lpCommandLine);
            const core::CommandLineToken tok = core::extractCommandLineToken(cmdView);
            if (tok.wasQuoted) {
              if (!tok.unterminatedQuote) {
                const std::wstring cmdToken(
                    cmdView.substr(tok.tokenStart, tok.tokenLength));
                cmdReroute = RerouteW::create(context, callContext, cmdToken.c_str());
                cend       = lpCommandLine + tok.endIndex;
              }
            } else if (tok.tokenLength > 0) {
              LPCWSTR tokenBase = lpCommandLine + tok.tokenStart;
              LPCWSTR scan      = lpCommandLine + tok.endIndex;
              while (true) {
                const std::wstring cmdToken(tokenBase,
                                            static_cast<size_t>(scan - tokenBase));
                cmdReroute = RerouteW::create(context, callContext, cmdToken.c_str());
                if (cmdReroute.wasRerouted() || pathIsFile(cmdReroute.fileName())) {
                  cend = const_cast<LPWSTR>(scan);
                  break;
                }
                while (*scan == L' ') {
                  ++scan;
                }
                if (!*scan) {
                  break;
                }
                while (*scan && *scan != L' ') {
                  ++scan;
                }
              }
            }
          }

          applicationReroute =
              RerouteW::create(context, callContext, lpApplicationName);

          if (lpCurrentDirectory != nullptr && !pathExists(lpCurrentDirectory)) {
            cwdReroute = RerouteW::create(context, callContext, lpCurrentDirectory);
          }

          dllPath        = context->dllPath();
          callParameters = context->callParameters();
        }

        LPCWSTR effectiveCwd =
            cwdReroute.wasRerouted() ? cwdReroute.fileName() : lpCurrentDirectory;

        std::wstring cmdline;
        if (cend && cmdReroute.wasRerouted() && cmdReroute.fileName()) {
          auto fileName = cmdReroute.fileName();
          cmdline.reserve(wcslen(fileName) + wcslen(cend) + 2);
          if (*fileName != L'"') {
            cmdline += L"\"";
          }
          cmdline += fileName;
          if (*fileName != L'"') {
            cmdline += L"\"";
          }
          cmdline += cend;
        }

        PRE_REALCALL
        BOOL res = CreateProcessInternalW(
            token, applicationReroute.fileName(),
            cmdline.empty() ? lpCommandLine : &cmdline[0], lpProcessAttributes,
            lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment,
            effectiveCwd, lpStartupInfo, lpProcessInformation, newToken);
        POST_REALCALL

        BOOL blacklisted = FALSE;
        {
          auto context = READ_CONTEXT();
          blacklisted  = context->executableBlacklisted(applicationReroute.fileName(),
                                                        cmdReroute.fileName());
        }

        if (res) {
          if (!blacklisted) {
            try {
              injectProcess(dllPath, callParameters, *lpProcessInformation);
            } catch (const std::exception& e) {
              spdlog::get("hooks")->error("failed to inject into {0}: {1}",
                                          lpApplicationName != nullptr
                                              ? applicationReroute.fileName()
                                              : static_cast<LPCWSTR>(lpCommandLine),
                                          e.what());
            }
          }

          if (!susp && (ResumeThread(lpProcessInformation->hThread) == (DWORD)-1)) {
            spdlog::get("hooks")->error("failed to inject into spawned process");
            res = FALSE;
          }
        }

        LOG_CALL()
            .PARAM(lpApplicationName)
            .PARAM(applicationReroute.fileName())
            .PARAM(cmdReroute.fileName())
            .PARAM(res)
            .PARAM(callContext.lastError())
            .PARAM(cmdline);

        return res;
      });
}

BOOL WINAPI usvfs::hook_MoveFileA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName)
{
  auto bypass = [&]() {
    return orig_MoveFileA(lpExistingFileName, lpNewFileName);
  };
  if (lpExistingFileName == nullptr || lpNewFileName == nullptr ||
      detail::isHookBypassed<MutExHookGroup::SHELL_FILEOP, HookId::MoveFileA>()) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::NO_GROUP, HookId::MoveFileA>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> BOOL {
        const std::wstring existingFileName =
            ush::string_cast<std::wstring>(lpExistingFileName);
        const std::wstring newFileName = ush::string_cast<std::wstring>(lpNewFileName);
        PRE_REALCALL
        BOOL res = MoveFileW(existingFileName.c_str(), newFileName.c_str());
        POST_REALCALL
        return res;
      });
}

BOOL WINAPI usvfs::hook_MoveFileW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName)
{
  return executeWin32Hook<MutExHookGroup::SHELL_FILEOP, HookId::MoveFileW>(
      __MYFUNC__,
      [&]() {
        return orig_MoveFileW(lpExistingFileName, lpNewFileName);
      },
      [&](HookCallContext& callContext) -> BOOL {
        return VfsMutationService::moveFile(
            lpExistingFileName, lpNewFileName, 0, callContext, "hook_MoveFileW",
            [](LPCWSTR from, LPCWSTR to, DWORD flags) {
              return flags != 0 ? orig_MoveFileExW(from, to, flags)
                                : orig_MoveFileW(from, to);
            });
      });
}

BOOL WINAPI usvfs::hook_MoveFileExA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName,
                                    DWORD dwFlags)
{
  auto bypass = [&]() {
    return orig_MoveFileExA(lpExistingFileName, lpNewFileName, dwFlags);
  };
  if (lpExistingFileName == nullptr ||
      detail::isHookBypassed<MutExHookGroup::SHELL_FILEOP, HookId::MoveFileExA>()) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::NO_GROUP, HookId::MoveFileExA>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> BOOL {
        const std::wstring existingFileName =
            ush::string_cast<std::wstring>(lpExistingFileName);
        // lpNewFileName can be null if dwFlags is MOVEFILE_DELAY_UNTIL_REBOOT.
        const std::wstring newFileNameW = toOptionalWide(lpNewFileName);
        const wchar_t* newFileName = lpNewFileName ? newFileNameW.c_str() : nullptr;

        PRE_REALCALL
        BOOL res = MoveFileExW(existingFileName.c_str(), newFileName, dwFlags);
        POST_REALCALL
        return res;
      });
}

BOOL WINAPI usvfs::hook_MoveFileExW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName,
                                    DWORD dwFlags)
{
  return executeWin32Hook<MutExHookGroup::SHELL_FILEOP, HookId::MoveFileExW>(
      __MYFUNC__,
      [&]() {
        return orig_MoveFileExW(lpExistingFileName, lpNewFileName, dwFlags);
      },
      [&](HookCallContext& callContext) -> BOOL {
        return VfsMutationService::moveFile(lpExistingFileName, lpNewFileName, dwFlags,
                                            callContext, "hook_MoveFileExW",
                                            [](LPCWSTR from, LPCWSTR to, DWORD flags) {
                                              return orig_MoveFileExW(from, to, flags);
                                            });
      });
}

BOOL WINAPI usvfs::hook_MoveFileWithProgressA(LPCSTR lpExistingFileName,
                                              LPCSTR lpNewFileName,
                                              LPPROGRESS_ROUTINE lpProgressRoutine,
                                              LPVOID lpData, DWORD dwFlags)
{
  auto bypass = [&]() {
    return orig_MoveFileWithProgressA(lpExistingFileName, lpNewFileName,
                                      lpProgressRoutine, lpData, dwFlags);
  };
  if (lpExistingFileName == nullptr ||
      detail::isHookBypassed<MutExHookGroup::SHELL_FILEOP,
                             HookId::MoveFileWithProgressA>()) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::NO_GROUP, HookId::MoveFileWithProgressA>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> BOOL {
        const std::wstring existingFileName =
            ush::string_cast<std::wstring>(lpExistingFileName);
        const std::wstring newFileNameW = toOptionalWide(lpNewFileName);
        const wchar_t* newFileName = lpNewFileName ? newFileNameW.c_str() : nullptr;

        PRE_REALCALL
        BOOL res = MoveFileWithProgressW(existingFileName.c_str(), newFileName,
                                         lpProgressRoutine, lpData, dwFlags);
        POST_REALCALL
        return res;
      });
}

BOOL WINAPI usvfs::hook_MoveFileWithProgressW(LPCWSTR lpExistingFileName,
                                              LPCWSTR lpNewFileName,
                                              LPPROGRESS_ROUTINE lpProgressRoutine,
                                              LPVOID lpData, DWORD dwFlags)
{
  return executeWin32Hook<MutExHookGroup::SHELL_FILEOP, HookId::MoveFileWithProgressW>(
      __MYFUNC__,
      [&]() {
        return orig_MoveFileWithProgressW(lpExistingFileName, lpNewFileName,
                                          lpProgressRoutine, lpData, dwFlags);
      },
      [&](HookCallContext& callContext) -> BOOL {
        return VfsMutationService::moveFile(
            lpExistingFileName, lpNewFileName, dwFlags, callContext,
            "hook_MoveFileWithProgressW", [&](LPCWSTR from, LPCWSTR to, DWORD flags) {
              return orig_MoveFileWithProgressW(from, to, lpProgressRoutine, lpData,
                                                flags);
            });
      });
}

BOOL WINAPI usvfs::hook_CopyFileExW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName,
                                    LPPROGRESS_ROUTINE lpProgressRoutine, LPVOID lpData,
                                    LPBOOL pbCancel, DWORD dwCopyFlags)
{
  return executeWin32Hook<MutExHookGroup::SHELL_FILEOP, HookId::CopyFileExW>(
      __MYFUNC__,
      [&]() {
        return orig_CopyFileExW(lpExistingFileName, lpNewFileName, lpProgressRoutine,
                                lpData, pbCancel, dwCopyFlags);
      },
      [&](HookCallContext& callContext) -> BOOL {
        return VfsMutationService::copyFile<BOOL>(
            lpExistingFileName, lpNewFileName,
            (dwCopyFlags & COPY_FILE_FAIL_IF_EXISTS) == 0, callContext,
            "hook_CopyFileExW",
            [](DWORD) {
              return FALSE;
            },
            [&](LPCWSTR from, LPCWSTR to) {
              return orig_CopyFileExW(from, to, lpProgressRoutine, lpData, pbCancel,
                                      dwCopyFlags);
            },
            [](BOOL r) {
              return r != FALSE;
            });
      });
}

DWORD WINAPI usvfs::hook_GetCurrentDirectoryA(DWORD nBufferLength, LPSTR lpBuffer)
{
  return executeWin32Hook<MutExHookGroup::NO_GROUP, HookId::GetCurrentDirectoryA>(
      __MYFUNC__,
      [&]() {
        return orig_GetCurrentDirectoryA(nBufferLength, lpBuffer);
      },
      [&](HookCallContext& callContext) -> DWORD {
        std::wstring wideBuf;
        DWORD neededWide  = 0;
        DWORD writtenWide = 0;
        PRE_REALCALL
        neededWide = GetCurrentDirectoryW(0, nullptr);
        POST_REALCALL
        for (int attempt = 0; attempt < 4; ++attempt) {
          if (neededWide == 0) {
            return 0;
          }
          wideBuf.assign(neededWide, L'\0');
          PRE_REALCALL
          writtenWide = GetCurrentDirectoryW(neededWide, wideBuf.data());
          POST_REALCALL
          if (writtenWide == 0) {
            return 0;
          }
          if (writtenWide < neededWide) {
            break;
          }
          neededWide = writtenWide;
        }
        if (writtenWide == 0 || writtenWide >= neededWide) {
          return 0;
        }
        wideBuf.resize(writtenWide);

        const UINT cp = ::AreFileApisANSI() ? CP_ACP : CP_OEMCP;
        if (nBufferLength == 0 || lpBuffer == nullptr) {
          const int required = ::WideCharToMultiByte(cp, 0, wideBuf.c_str(), -1,
                                                     nullptr, 0, nullptr, nullptr);
          return required > 0 ? static_cast<DWORD>(required) : 0;
        }

        const int converted =
            ::WideCharToMultiByte(cp, 0, wideBuf.c_str(), -1, lpBuffer,
                                  static_cast<int>(nBufferLength), nullptr, nullptr);
        if (converted > 0) {
          // Win32 contract: return length EXCLUDING terminating NUL on success.
          return static_cast<DWORD>(converted - 1);
        }
        if (::GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
          const int required = ::WideCharToMultiByte(cp, 0, wideBuf.c_str(), -1,
                                                     nullptr, 0, nullptr, nullptr);
          return required > 0 ? static_cast<DWORD>(required) : 0;
        }
        return 0;
      });
}

DWORD WINAPI usvfs::hook_GetCurrentDirectoryW(DWORD nBufferLength, LPWSTR lpBuffer)
{
  return executeWin32Hook<MutExHookGroup::NO_GROUP, HookId::GetCurrentDirectoryW>(
      __MYFUNC__,
      [&]() {
        return orig_GetCurrentDirectoryW(nBufferLength, lpBuffer);
      },
      [&](HookCallContext& callContext) -> DWORD {
        DWORD res = 0;
        std::wstring actualCWD;

        if (!READ_CONTEXT()->processState().currentDirectory().get(actualCWD)) {
          PRE_REALCALL
          res = orig_GetCurrentDirectoryW(nBufferLength, lpBuffer);
          POST_REALCALL
        } else {
          ush::wcsncpy_sz(
              lpBuffer, actualCWD.data(),
              std::min(static_cast<size_t>(nBufferLength), actualCWD.size() + 1));

          if (actualCWD.size() < nBufferLength) {
            res = static_cast<DWORD>(actualCWD.size());
          } else {
            res = static_cast<DWORD>(actualCWD.size() + 1);
          }
        }

        if (nBufferLength && lpBuffer) {
          LOG_CALL()
              .PARAM(std::wstring(lpBuffer, std::min<DWORD>(res, nBufferLength)))
              .PARAM(nBufferLength)
              .PARAM(actualCWD.size())
              .PARAM(res)
              .PARAM(callContext.lastError());
        }

        return res;
      });
}

BOOL WINAPI usvfs::hook_SetCurrentDirectoryA(LPCSTR lpPathName)
{
  auto bypass = [&]() {
    return orig_SetCurrentDirectoryA(lpPathName);
  };
  if (lpPathName == nullptr) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::NO_GROUP, HookId::SetCurrentDirectoryA>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> BOOL {
        const std::wstring widePath = ush::string_cast<std::wstring>(lpPathName);
        PRE_REALCALL
        BOOL res = SetCurrentDirectoryW(widePath.c_str());
        POST_REALCALL
        return res;
      });
}

BOOL WINAPI usvfs::hook_SetCurrentDirectoryW(LPCWSTR lpPathName)
{
  auto bypass = [&]() {
    return orig_SetCurrentDirectoryW(lpPathName);
  };
  if (lpPathName == nullptr) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::NO_GROUP, HookId::SetCurrentDirectoryW>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> BOOL {
        const fs::path realPath =
            RerouteW::canonizePath(RerouteW::absolutePath(lpPathName));
        const std::wstring realPathStr = realPath.wstring();
        std::wstring finalRoute;
        BOOL found    = FALSE;
        bool rerouted = false;

        if (pathExists(realPathStr.c_str())) {
          finalRoute = realPathStr;
        } else {
          WCHAR processDir[MAX_PATH];
          if (::GetModuleFileNameW(nullptr, processDir, MAX_PATH) != 0 &&
              ::PathRemoveFileSpecW(processDir)) {
            WCHAR processName[MAX_PATH];
            if (::GetModuleFileNameW(nullptr, processName, MAX_PATH) != 0) {
              LPCWSTR exeLeaf      = ::PathFindFileNameW(processName);
              fs::path routedName  = realPath / exeLeaf;
              RerouteW rerouteTest = RerouteW::create(READ_CONTEXT(), callContext,
                                                      routedName.wstring().c_str());
              if (rerouteTest.wasRerouted()) {
                std::wstring reroutedPath = rerouteTest.fileName();
                if (routedName.wstring().find(processDir) != std::wstring::npos) {
                  fs::path finalPath(reroutedPath);
                  finalRoute = finalPath.parent_path().wstring();
                  found      = TRUE;
                  rerouted   = true;
                }
              }
            }
          }

          if (!found) {
            RerouteW reroute =
                RerouteW::create(READ_CONTEXT(), callContext, realPathStr.c_str());
            finalRoute = reroute.fileName();
            rerouted   = reroute.wasRerouted();
          }
        }

        PRE_REALCALL
        BOOL res = orig_SetCurrentDirectoryW(finalRoute.c_str());
        POST_REALCALL

        if (res) {
          auto readCtx = READ_CONTEXT();
          auto& state  = readCtx->processState();
          if (!state.currentDirectory().set(realPathStr)) {
            spdlog::get("usvfs")->warn(
                "Updating actual current directory failed: {} ?!",
                string_cast<std::string>(realPathStr));
          }
          if (rerouted) {
            state.currentDirectory().setVirtualized(
                usvfs::core::canonicalizeLexical(realPathStr),
                usvfs::core::canonicalizeLexical(finalRoute));
          } else {
            state.currentDirectory().clearVirtualized();
          }
          state.handlePaths().insertCurrentDirectory();
        }

        LOG_CALL()
            .PARAM(lpPathName)
            .PARAM(realPathStr)
            .PARAM(finalRoute)
            .PARAM(res)
            .PARAM(callContext.lastError());

        return res;
      });
}

DLLEXPORT BOOL WINAPI usvfs::hook_CreateDirectoryW(
    LPCWSTR lpPathName, LPSECURITY_ATTRIBUTES lpSecurityAttributes)
{
  return executeWin32Hook<MutExHookGroup::NO_GROUP, HookId::CreateDirectoryW>(
      __MYFUNC__,
      [&]() {
        return orig_CreateDirectoryW(lpPathName, lpSecurityAttributes);
      },
      [&](HookCallContext& callContext) -> BOOL {
        RerouteW reroute =
            RerouteW::createOrNew(READ_CONTEXT(), callContext, lpPathName);

        PRE_REALCALL
        BOOL res = orig_CreateDirectoryW(reroute.fileName(), lpSecurityAttributes);
        POST_REALCALL

        if (res && reroute.newReroute()) {
          reroute.insertMapping(WRITE_CONTEXT(), true);
        }

        if (reroute.wasRerouted()) {
          LOG_CALL()
              .PARAM(lpPathName)
              .PARAM(reroute.fileName())
              .PARAM(res)
              .PARAM(callContext.lastError());
        }
        return res;
      });
}

DWORD WINAPI usvfs::hook_GetFullPathNameA(LPCSTR lpFileName, DWORD nBufferLength,
                                          LPSTR lpBuffer, LPSTR* lpFilePart)
{
  auto bypass = [&]() {
    return orig_GetFullPathNameA(lpFileName, nBufferLength, lpBuffer, lpFilePart);
  };
  if (lpFileName == nullptr) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::FULL_PATHNAME, HookId::GetFullPathNameA>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> DWORD {
        std::string resolvedWithCMD;
        if (lpFileName[0] != '\0') {
          std::wstring actualCWD;
          const std::wstring wideInput =
              ush::string_cast<std::wstring>(lpFileName, CodePage::LOCAL);
          const bool isUncOrDevice = wideInput.size() >= 2 &&
                                     ((wideInput[0] == L'\\' || wideInput[0] == L'/') &&
                                      (wideInput[1] == L'\\' || wideInput[1] == L'/'));
          if (!isUncOrDevice &&
              READ_CONTEXT()->processState().currentDirectory().get(
                  actualCWD, wideInput.c_str()) &&
              actualCWD.size() >= 2) {
            fs::path filePath(wideInput);
            if (!filePath.is_absolute()) {
              std::wstring joined;
              if (filePath.has_root_directory()) {
                joined.assign(actualCWD.data(), 2);
                joined.append(wideInput);
              } else {
                joined = (fs::path(actualCWD) / filePath.relative_path()).wstring();
              }
              resolvedWithCMD = ush::string_cast<std::string>(joined, CodePage::LOCAL);
            }
          }
        }

        PRE_REALCALL
        DWORD res = orig_GetFullPathNameA(
            resolvedWithCMD.empty() ? lpFileName : resolvedWithCMD.c_str(),
            nBufferLength, lpBuffer, lpFilePart);
        POST_REALCALL
        return res;
      });
}

DWORD WINAPI usvfs::hook_GetFullPathNameW(LPCWSTR lpFileName, DWORD nBufferLength,
                                          LPWSTR lpBuffer, LPWSTR* lpFilePart)
{
  auto bypass = [&]() {
    return orig_GetFullPathNameW(lpFileName, nBufferLength, lpBuffer, lpFilePart);
  };
  if (lpFileName == nullptr) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::FULL_PATHNAME, HookId::GetFullPathNameW>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> DWORD {
        std::wstring resolvedWithCMD;
        if (lpFileName[0] != L'\0') {
          std::wstring actualCWD;
          const std::wstring_view inView(lpFileName);
          const bool isUncOrDevice =
              inView.size() >= 2 && ((inView[0] == L'\\' || inView[0] == L'/') &&
                                     (inView[1] == L'\\' || inView[1] == L'/'));
          if (!isUncOrDevice &&
              READ_CONTEXT()->processState().currentDirectory().get(actualCWD,
                                                                    lpFileName) &&
              actualCWD.size() >= 2) {
            fs::path filePath(lpFileName);
            if (!filePath.is_absolute()) {
              if (filePath.has_root_directory()) {
                resolvedWithCMD.assign(actualCWD.data(), 2);
                resolvedWithCMD.append(inView);
              } else {
                resolvedWithCMD =
                    (fs::path(actualCWD) / filePath.relative_path()).wstring();
              }
            }
          }
        }

        PRE_REALCALL
        DWORD res = orig_GetFullPathNameW(
            resolvedWithCMD.empty() ? lpFileName : resolvedWithCMD.c_str(),
            nBufferLength, lpBuffer, lpFilePart);
        POST_REALCALL
        return res;
      });
}

DWORD WINAPI usvfs::hook_GetModuleFileNameA(HMODULE hModule, LPSTR lpFilename,
                                            DWORD nSize)
{
  return executeWin32Hook<MutExHookGroup::ALL_GROUPS, HookId::GetModuleFileNameA>(
      __MYFUNC__,
      [&]() {
        return orig_GetModuleFileNameA(hModule, lpFilename, nSize);
      },
      [&](HookCallContext& callContext) -> DWORD {
        return getModuleFileNameImpl(hModule, lpFilename, nSize,
                                     orig_GetModuleFileNameA, callContext);
      });
}

DWORD WINAPI usvfs::hook_GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename,
                                            DWORD nSize)
{
  return executeWin32Hook<MutExHookGroup::ALL_GROUPS, HookId::GetModuleFileNameW>(
      __MYFUNC__,
      [&]() {
        return orig_GetModuleFileNameW(hModule, lpFilename, nSize);
      },
      [&](HookCallContext& callContext) -> DWORD {
        return getModuleFileNameImpl(hModule, lpFilename, nSize,
                                     orig_GetModuleFileNameW, callContext);
      });
}

HANDLE WINAPI usvfs::hook_FindFirstFileExW(
    LPCWSTR lpFileName, FINDEX_INFO_LEVELS fInfoLevelId, LPVOID lpFindFileData,
    FINDEX_SEARCH_OPS fSearchOp, LPVOID lpSearchFilter, DWORD dwAdditionalFlags)
{
  return executeWin32Hook<MutExHookGroup::SEARCH_FILES, HookId::FindFirstFileExW>(
      __MYFUNC__,
      [&]() {
        return orig_FindFirstFileExW(lpFileName, fInfoLevelId, lpFindFileData,
                                     fSearchOp, lpSearchFilter, dwAdditionalFlags);
      },
      [&](HookCallContext& callContext) -> HANDLE {
        if (lpFileName) {
          const auto len = wcslen(lpFileName);
          if (len > 0 &&
              (lpFileName[len - 1] == L'\\' || lpFileName[len - 1] == L'/')) {
            spdlog::get("usvfs")->warn(
                "hook_FindFirstFileExW(): path '{}' ends with slash, always fails",
                fs::path(lpFileName).string());
            callContext.updateLastError(ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
          }
        }

        const bool hadExtendedPrefix =
            (lpFileName != nullptr &&
             std::wstring_view(lpFileName).starts_with(LR"(\\?\)"));

        fs::path finalPath;
        fs::path originalPath;
        bool haveOriginalPath = false;
        bool usedRewrite      = false;

        auto ensureOriginalPath = [&]() -> const fs::path& {
          if (!haveOriginalPath) {
            std::wstring canon = core::canonicalizeLexical(
                RerouteW::absolutePathStr(lpFileName), hadExtendedPrefix);
            if (hadExtendedPrefix && canon.size() >= MAX_PATH &&
                !canon.starts_with(LR"(\\?\)")) {
              if (canon.starts_with(LR"(\\)")) {
                canon.replace(0, 2, LR"(\\?\UNC\)");
              } else {
                canon.insert(0, LR"(\\?\)");
              }
            }
            originalPath     = std::move(canon);
            haveOriginalPath = true;
          }
          return originalPath;
        };

        bool fastPath = false;
        if (lpFileName != nullptr) {
          const std::wstring_view inView(lpFileName);
          if (inView.size() >= 3 &&
              ((inView[0] >= L'A' && inView[0] <= L'Z') ||
               (inView[0] >= L'a' && inView[0] <= L'z')) &&
              inView[1] == L':' && (inView[2] == L'\\' || inView[2] == L'/') &&
              !core::needsLexicalCanonicalize(inView)) {
            auto* state = HookContext::tryProcessState();
            fastPath = (state == nullptr || !state->currentDirectory().isVirtualized());
          }
        }

        const LPCWSTR initialQuery =
            fastPath ? lpFileName : ensureOriginalPath().c_str();

        PRE_REALCALL
        HANDLE res =
            orig_FindFirstFileExW(initialQuery, fInfoLevelId, lpFindFileData, fSearchOp,
                                  lpSearchFilter, dwAdditionalFlags);
        POST_REALCALL

        if (res == INVALID_HANDLE_VALUE) {
          const fs::path& orig  = ensureOriginalPath();
          fs::path searchPath   = orig.filename();
          fs::path parentPath   = orig.parent_path();
          std::wstring findPath = parentPath.wstring();
          while (findPath.find_first_of(L"*?<>\"") != std::wstring::npos) {
            searchPath = parentPath.filename() / searchPath;
            parentPath = parentPath.parent_path();
            findPath   = parentPath.wstring();
          }
          RerouteW reroute =
              RerouteW::create(READ_CONTEXT(), callContext, parentPath.c_str());
          if (reroute.wasRerouted()) {
            std::wstring combined =
                (fs::path(reroute.fileName()) / searchPath.wstring()).wstring();
            if (hadExtendedPrefix && combined.size() >= MAX_PATH &&
                !combined.starts_with(LR"(\\?\)")) {
              if (combined.starts_with(LR"(\\)")) {
                combined.replace(0, 2, LR"(\\?\UNC\)");
              } else {
                combined.insert(0, LR"(\\?\)");
              }
            }
            finalPath = std::move(combined);
          }
          if (!finalPath.empty()) {
            PRE_REALCALL
            usedRewrite = true;
            res = orig_FindFirstFileExW(finalPath.c_str(), fInfoLevelId, lpFindFileData,
                                        fSearchOp, lpSearchFilter, dwAdditionalFlags);
            POST_REALCALL
          }
        }

        LOG_CALL()
            .PARAM(lpFileName)
            .PARAM(initialQuery)
            .PARAM(res)
            .PARAM(callContext.lastError());
        if (usedRewrite) {
          LOG_CALL()
              .PARAM(lpFileName)
              .PARAM(finalPath.c_str())
              .PARAM(res)
              .PARAM(callContext.lastError());
        }
        return res;
      },
      INVALID_HANDLE_VALUE);
}

HRESULT WINAPI usvfs::hook_CopyFile2(PCWSTR pwszExistingFileName,
                                     PCWSTR pwszNewFileName,
                                     COPYFILE2_EXTENDED_PARAMETERS* pExtendedParameters)
{
  return executeWin32Hook<MutExHookGroup::SHELL_FILEOP, HookId::CopyFile2>(
      __MYFUNC__,
      [&]() {
        return CopyFile2(pwszExistingFileName, pwszNewFileName, pExtendedParameters);
      },
      [&](HookCallContext& callContext) -> HRESULT {
        return VfsMutationService::copyFile<HRESULT>(
            pwszExistingFileName, pwszNewFileName,
            !pExtendedParameters ||
                (pExtendedParameters->dwCopyFlags & COPY_FILE_FAIL_IF_EXISTS) == 0,
            callContext, "hook_CopyFile2",
            [](DWORD err) {
              return HRESULT_FROM_WIN32(err);
            },
            [&](LPCWSTR from, LPCWSTR to) {
              return CopyFile2(from, to, pExtendedParameters);
            },
            [](HRESULT r) {
              return SUCCEEDED(r);
            });
      },
      E_FAIL);
}

DWORD WINAPI usvfs::hook_GetPrivateProfileStringA(LPCSTR lpAppName, LPCSTR lpKeyName,
                                                  LPCSTR lpDefault,
                                                  LPSTR lpReturnedString, DWORD nSize,
                                                  LPCSTR lpFileName)
{
  auto bypass = [&]() {
    return orig_GetPrivateProfileStringA(lpAppName, lpKeyName, lpDefault,
                                         lpReturnedString, nSize, lpFileName);
  };
  if (!RerouteW::interestingPath(lpFileName)) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::OPEN_FILE, HookId::GetPrivateProfileStringA>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> DWORD {
        return getPrivateProfileImpl(
            lpFileName,
            [&](LPCSTR rerouted) {
              return orig_GetPrivateProfileStringA(lpAppName, lpKeyName, lpDefault,
                                                   lpReturnedString, nSize, rerouted);
            },
            [&](LPCWSTR wideRerouted) -> DWORD {
              const std::wstring appW = ansiToWideOpt(lpAppName);
              const std::wstring keyW = ansiToWideOpt(lpKeyName);
              const std::wstring defW = ansiToWideOpt(lpDefault);
              const DWORD wideCap     = std::max<DWORD>(nSize, 256u);
              std::wstring wideOut(wideCap, L'\0');
              const DWORD wideLen =
                  orig_GetPrivateProfileStringW(lpAppName ? appW.c_str() : nullptr,
                                                lpKeyName ? keyW.c_str() : nullptr,
                                                lpDefault ? defW.c_str() : nullptr,
                                                wideOut.data(), wideCap, wideRerouted);
              const bool doubleNull = (lpAppName == nullptr || lpKeyName == nullptr);
              return copyWideIniResultToAnsi(wideOut, wideLen, doubleNull,
                                             lpReturnedString, nSize);
            },
            callContext, lpAppName, lpKeyName);
      });
}

DWORD WINAPI usvfs::hook_GetPrivateProfileStringW(LPCWSTR lpAppName, LPCWSTR lpKeyName,
                                                  LPCWSTR lpDefault,
                                                  LPWSTR lpReturnedString, DWORD nSize,
                                                  LPCWSTR lpFileName)
{
  auto bypass = [&]() {
    return orig_GetPrivateProfileStringW(lpAppName, lpKeyName, lpDefault,
                                         lpReturnedString, nSize, lpFileName);
  };
  if (!RerouteW::interestingPath(lpFileName)) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::OPEN_FILE, HookId::GetPrivateProfileStringW>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> DWORD {
        return getPrivateProfileImpl(
            lpFileName,
            [&](LPCWSTR rerouted) {
              return orig_GetPrivateProfileStringW(lpAppName, lpKeyName, lpDefault,
                                                   lpReturnedString, nSize, rerouted);
            },
            [&](LPCWSTR rerouted) {
              return orig_GetPrivateProfileStringW(lpAppName, lpKeyName, lpDefault,
                                                   lpReturnedString, nSize, rerouted);
            },
            callContext, lpAppName, lpKeyName);
      });
}

DWORD WINAPI usvfs::hook_GetPrivateProfileSectionA(LPCSTR lpAppName,
                                                   LPSTR lpReturnedString, DWORD nSize,
                                                   LPCSTR lpFileName)
{
  auto bypass = [&]() {
    return orig_GetPrivateProfileSectionA(lpAppName, lpReturnedString, nSize,
                                          lpFileName);
  };
  if (!RerouteW::interestingPath(lpFileName)) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::OPEN_FILE, HookId::GetPrivateProfileSectionA>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> DWORD {
        return getPrivateProfileImpl(
            lpFileName,
            [&](LPCSTR rerouted) {
              return orig_GetPrivateProfileSectionA(lpAppName, lpReturnedString, nSize,
                                                    rerouted);
            },
            [&](LPCWSTR wideRerouted) -> DWORD {
              const std::wstring appW = ansiToWideOpt(lpAppName);
              const DWORD wideCap     = std::max<DWORD>(nSize, 256u);
              std::wstring wideOut(wideCap, L'\0');
              const DWORD wideLen =
                  orig_GetPrivateProfileSectionW(lpAppName ? appW.c_str() : nullptr,
                                                 wideOut.data(), wideCap, wideRerouted);
              return copyWideIniResultToAnsi(wideOut, wideLen, true, lpReturnedString,
                                             nSize);
            },
            callContext, lpAppName, static_cast<LPCSTR>(nullptr));
      });
}

DWORD WINAPI usvfs::hook_GetPrivateProfileSectionW(LPCWSTR lpAppName,
                                                   LPWSTR lpReturnedString, DWORD nSize,
                                                   LPCWSTR lpFileName)
{
  auto bypass = [&]() {
    return orig_GetPrivateProfileSectionW(lpAppName, lpReturnedString, nSize,
                                          lpFileName);
  };
  if (!RerouteW::interestingPath(lpFileName)) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::OPEN_FILE, HookId::GetPrivateProfileSectionW>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> DWORD {
        return getPrivateProfileImpl(
            lpFileName,
            [&](LPCWSTR rerouted) {
              return orig_GetPrivateProfileSectionW(lpAppName, lpReturnedString, nSize,
                                                    rerouted);
            },
            [&](LPCWSTR rerouted) {
              return orig_GetPrivateProfileSectionW(lpAppName, lpReturnedString, nSize,
                                                    rerouted);
            },
            callContext, lpAppName, static_cast<LPCWSTR>(nullptr));
      });
}

BOOL WINAPI usvfs::hook_WritePrivateProfileStringA(LPCSTR lpAppName, LPCSTR lpKeyName,
                                                   LPCSTR lpString, LPCSTR lpFileName)
{
  auto bypass = [&]() {
    return orig_WritePrivateProfileStringA(lpAppName, lpKeyName, lpString, lpFileName);
  };
  if (!RerouteW::interestingPath(lpFileName)) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::OPEN_FILE,
                          HookId::WritePrivateProfileStringA>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> BOOL {
        return writePrivateProfileStringImpl(
            lpAppName, lpKeyName, lpString, lpFileName,
            "hook_WritePrivateProfileStringA",
            [&](LPCSTR rerouted) {
              return orig_WritePrivateProfileStringA(lpAppName, lpKeyName, lpString,
                                                     rerouted);
            },
            [&](LPCWSTR wideRerouted) -> BOOL {
              const std::wstring appW = ansiToWideOpt(lpAppName);
              const std::wstring keyW = ansiToWideOpt(lpKeyName);
              const std::wstring strW = ansiToWideOpt(lpString);
              return orig_WritePrivateProfileStringW(lpAppName ? appW.c_str() : nullptr,
                                                     lpKeyName ? keyW.c_str() : nullptr,
                                                     lpString ? strW.c_str() : nullptr,
                                                     wideRerouted);
            },
            callContext);
      });
}

BOOL WINAPI usvfs::hook_WritePrivateProfileStringW(LPCWSTR lpAppName, LPCWSTR lpKeyName,
                                                   LPCWSTR lpString, LPCWSTR lpFileName)
{
  auto bypass = [&]() {
    return orig_WritePrivateProfileStringW(lpAppName, lpKeyName, lpString, lpFileName);
  };
  if (!RerouteW::interestingPath(lpFileName)) {
    return bypass();
  }
  return executeWin32Hook<MutExHookGroup::OPEN_FILE,
                          HookId::WritePrivateProfileStringW>(
      __MYFUNC__, bypass, [&](HookCallContext& callContext) -> BOOL {
        return writePrivateProfileStringImpl(
            lpAppName, lpKeyName, lpString, lpFileName,
            "hook_WritePrivateProfileStringW",
            [&](LPCWSTR rerouted) {
              return orig_WritePrivateProfileStringW(lpAppName, lpKeyName, lpString,
                                                     rerouted);
            },
            [&](LPCWSTR rerouted) {
              return orig_WritePrivateProfileStringW(lpAppName, lpKeyName, lpString,
                                                     rerouted);
            },
            callContext);
      });
}

VOID WINAPI usvfs::hook_ExitProcess(UINT exitCode)
{
  executeWin32VoidHook<MutExHookGroup::NO_GROUP, HookId::ExitProcess>(
      __MYFUNC__,
      [&]() {
        orig_ExitProcess(exitCode);
      },
      [&](HookCallContext&) {
        LOG_CALL().PARAM(exitCode);
        prepareProcessExit();
        orig_ExitProcess(exitCode);
      });
}
