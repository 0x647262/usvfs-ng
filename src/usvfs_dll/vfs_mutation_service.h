#pragma once

#include <string>

#include <boost/filesystem.hpp>
#include <loghelpers.h>
#include <windows_sane.h>

#include "hookcallcontext.h"
#include "hookcontext.h"
#include "maptracker.h"

namespace usvfs
{

// Centralizes VFS mutation orchestration shared by MoveFile*, CopyFile*, and
// WritePrivateProfileString* hooks so drive-crossing, delete tracking, and
// mapping updates stay consistent across all entry points.
class VfsMutationService
{
public:
  static inline WCHAR pathNameDriveLetter(LPCWSTR path)
  {
    if (!path || !path[0]) {
      return 0;
    }
    if (path[1] == L':') {
      return path[0];
    }
    std::wstring buf;
    if (path[0] != L'\\') {
      buf  = winapi::wide::getFullPathName(path).first;
      path = buf.c_str();
      if (!path[0] || path[1] == L':') {
        return path[0];
      }
    }
    // Check for \??\C:
    if (path[1] && path[2] && path[3] && path[4] && path[0] == L'\\' &&
        path[3] == L'\\' && path[5] == L':') {
      return path[4];
    }
    return 0;
  }

  static inline bool pathsOnDifferentDrives(LPCWSTR path1, LPCWSTR path2)
  {
    const WCHAR drive1 = pathNameDriveLetter(path1);
    const WCHAR drive2 = pathNameDriveLetter(path2);
    return drive1 && drive2 && towupper(drive1) != towupper(drive2);
  }

  static inline bool rewriteChangedDrives(LPCWSTR lpExistingFileName,
                                          LPCWSTR lpNewFileName,
                                          const RerouteW& readReroute,
                                          const CreateRerouter& writeReroute)
  {
    return (readReroute.wasRerouted() || writeReroute.wasRerouted()) &&
           pathsOnDifferentDrives(readReroute.fileName(), writeReroute.fileName()) &&
           !pathsOnDifferentDrives(lpExistingFileName, lpNewFileName);
  }

  static inline BOOL moveDirectoryAcrossDrives(std::wstring_view from,
                                               std::wstring_view to,
                                               HookCallContext& callContext)
  {
    auto makeDoubleNull = [](std::wstring_view s) {
      std::wstring out(s);
      while (!out.empty() && out.back() == L'\0') {
        out.pop_back();
      }
      out.append(2, L'\0');
      return out;
    };
    const std::wstring fromZZ = makeDoubleNull(from);
    const std::wstring toZZ   = makeDoubleNull(to);

    SHFILEOPSTRUCTW sf{};
    sf.wFunc        = FO_MOVE;
    sf.hwnd         = nullptr;
    sf.fFlags       = FOF_NOCONFIRMATION | FOF_NOCONFIRMMKDIR | FOF_NOERRORUI;
    sf.pFrom        = fromZZ.c_str();
    sf.pTo          = toZZ.c_str();
    const int shRes = ::SHFileOperationW(&sf);
    switch (shRes) {
    case 0x78:
      callContext.updateLastError(ERROR_ACCESS_DENIED);
      break;
    case 0x7C:
      callContext.updateLastError(ERROR_FILE_NOT_FOUND);
      break;
    case 0x7E:
    case 0x80:
      callContext.updateLastError(ERROR_FILE_EXISTS);
      break;
    default:
      callContext.updateLastError(static_cast<DWORD>(shRes));
      break;
    }
    return shRes == 0 ? TRUE : FALSE;
  }

  // Unified implementation for MoveFileW, MoveFileExW, and MoveFileWithProgressW.
  // Always sets MOVEFILE_COPY_ALLOWED when VFS rerouting crosses drives
  // (fixing the missing flag bug in the old hook_MoveFileExW).
  template <typename ExecuteMoveFn>
  static BOOL moveFile(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, DWORD dwFlags,
                       HookCallContext& callContext, const char* hookName,
                       ExecuteMoveFn&& executeMove)
  {
    RerouteW readReroute;
    CreateRerouter writeReroute;
    bool callOriginal = true;
    DWORD newFlags    = dwFlags;

    {
      auto context = READ_CONTEXT();
      readReroute  = RerouteW::create(context, callContext, lpExistingFileName);
      callOriginal = writeReroute.rerouteNew(
          context, callContext, lpNewFileName,
          (newFlags & MOVEFILE_REPLACE_EXISTING) != 0, hookName);
    }

    if (!callOriginal) {
      return FALSE;
    }

    const bool movedDrives = rewriteChangedDrives(lpExistingFileName, lpNewFileName,
                                                  readReroute, writeReroute);
    if (movedDrives) {
      newFlags |= MOVEFILE_COPY_ALLOWED;
    }

    const bool isDirectory = pathIsDirectory(readReroute.fileName());

    BOOL res = FALSE;
    if (isDirectory && movedDrives) {
      res = moveDirectoryAcrossDrives(readReroute.fileName(), writeReroute.fileName(),
                                      callContext);
    } else {
      PRE_REALCALL
      res = executeMove(readReroute.fileName(), writeReroute.fileName(), newFlags);
      POST_REALCALL
    }

    if (res) {
      // Do not apply CREATE_ALWAYS's ERROR_ALREADY_EXISTS override on a
      // successful move; Win32 MoveFile* reports ERROR_SUCCESS.
      callContext.updateLastError(ERROR_SUCCESS);
    } else {
      writeReroute.updateResult(callContext, false);
    }

    if (res && (newFlags & MOVEFILE_DELAY_UNTIL_REBOOT) == 0) {
      readReroute.removeMapping(WRITE_CONTEXT(), isDirectory);

      if (writeReroute.newReroute()) {
        if (isDirectory) {
          const std::wstring destCanonical =
              core::canonicalizeLexical(RerouteW::absolutePathStr(lpNewFileName));
          RerouteW::addDirectoryMapping(WRITE_CONTEXT(), fs::path(destCanonical),
                                        fs::path(writeReroute.fileName()));
        } else {
          writeReroute.insertMapping(WRITE_CONTEXT());
        }
      }
    }

    if (readReroute.wasRerouted() || writeReroute.wasRerouted() ||
        writeReroute.changedError()) {
      LOG_CALL()
          .PARAM(readReroute.fileName())
          .PARAM(writeReroute.fileName())
          .PARAMWRAP(dwFlags)
          .PARAMWRAP(newFlags)
          .PARAM(res)
          .PARAM(writeReroute.originalError())
          .PARAM(callContext.lastError());
    }

    return res;
  }

  // Unified implementation for CopyFileExW and CopyFile2.
  template <typename ResultT, typename MakeFailResultFn, typename ExecuteCopyFn,
            typename IsSuccessFn>
  static ResultT copyFile(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName,
                          bool replaceExisting, HookCallContext& callContext,
                          const char* hookName, MakeFailResultFn&& makeFailResult,
                          ExecuteCopyFn&& executeCopy, IsSuccessFn&& isSuccess)
  {
    RerouteW readReroute;
    CreateRerouter writeReroute;
    bool callOriginal = true;

    {
      auto context = READ_CONTEXT();
      readReroute  = RerouteW::create(context, callContext, lpExistingFileName);
      callOriginal = writeReroute.rerouteNew(context, callContext, lpNewFileName,
                                             replaceExisting, hookName);
    }

    if (!callOriginal) {
      return makeFailResult(callContext.lastError());
    }

    PRE_REALCALL
    ResultT res = executeCopy(readReroute.fileName(), writeReroute.fileName());
    POST_REALCALL

    const bool ok = isSuccess(res);
    if (ok) {
      callContext.updateLastError(ERROR_SUCCESS);
    } else {
      writeReroute.updateResult(callContext, false);
    }

    if (ok && writeReroute.newReroute()) {
      writeReroute.insertMapping(WRITE_CONTEXT());
    }

    if (readReroute.wasRerouted() || writeReroute.wasRerouted() ||
        writeReroute.changedError()) {
      LOG_CALL()
          .PARAM(readReroute.fileName())
          .PARAM(writeReroute.fileName())
          .PARAM(res)
          .PARAM(writeReroute.originalError())
          .PARAM(callContext.lastError());
    }

    return res;
  }
};

}  // namespace usvfs
