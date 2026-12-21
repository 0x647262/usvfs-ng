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

// this file depends on so many stuff that the easiest way is to include
// pch.h from shared
#include "pch.h"

#include <test_helpers.h>

#include <fstream>
#include <iostream>

#include <inject.h>
#include <stringutils.h>
#include <windows_sane.h>

#include <spdlog/sinks/stdout_sinks.h>
#include <spdlog/spdlog.h>

#include <hookcontext.h>
#include <hooks/kernel32.h>
#include <hooks/ntdll.h>
#include <logging.h>
#include <stringcast.h>
#include <unicodestring.h>
#include <usvfs.h>

#include <gmock/gmock-matchers.h>
#include <gtest/gtest.h>

namespace spd = spdlog;

namespace ush = usvfs::shared;

// name of a file to be created in the virtual fs. Shouldn't exist on disc but the
// directory must exist
static LPCSTR VIRTUAL_FILEA  = "C:/np.exe";
static LPCWSTR VIRTUAL_FILEW = L"C:/np.exe";

// a real file on disc that has to exist
static LPCSTR REAL_FILEA  = "C:/windows/notepad.exe";
static LPCWSTR REAL_FILEW = L"C:/windows/notepad.exe";

static LPCSTR REAL_DIRA  = "C:/windows/Logs";
static LPCWSTR REAL_DIRW = L"C:/windows/Logs";

static std::shared_ptr<spdlog::logger> logger()
{
  std::shared_ptr<spdlog::logger> result = spdlog::get("test");
  if (result.get() == nullptr) {
    result = spdlog::stdout_logger_mt("test");
  }
  return result;
}

auto defaultUsvfsParams(const char* instanceName = "usvfs_test")
{
  std::unique_ptr<usvfsParameters, decltype(&usvfsFreeParameters)> parameters{
      usvfsCreateParameters(), &usvfsFreeParameters};

  usvfsSetInstanceName(parameters.get(), instanceName);
  usvfsSetDebugMode(parameters.get(), true);
  usvfsSetLogLevel(parameters.get(), LogLevel::Debug);
  usvfsSetCrashDumpType(parameters.get(), CrashDumpsType::None);
  usvfsSetCrashDumpPath(parameters.get(), "");

  return std::move(parameters);
}

class USVFSTest : public testing::Test
{
public:
  void SetUp()
  {
    SHMLogger::create("usvfs");
    // need to initialize logging in the context of the dll
    usvfsInitLogging();
  }

  void TearDown()
  {
    std::array<char, 1024> buffer;
    while (SHMLogger::instance().tryGet(buffer.data(), buffer.size())) {
      std::cout << buffer.data() << std::endl;
    }
    SHMLogger::free();
  }

private:
};

class USVFSTestWithReroute : public testing::Test
{
public:
  void SetUp()
  {
    SHMLogger::create("usvfs");
    // need to initialize logging in the context of the dll
    usvfsInitLogging();

    auto params = defaultUsvfsParams();
    m_Context.reset(usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
    usvfs::RedirectionTreeContainer& tree = m_Context->redirectionTable();
    tree.addFile(
        ush::string_cast<std::string>(VIRTUAL_FILEW, ush::CodePage::UTF8).c_str(),
        usvfs::RedirectionDataLocal(REAL_FILEA));
  }

  void TearDown()
  {
    std::array<char, 1024> buffer;
    while (SHMLogger::instance().tryGet(buffer.data(), buffer.size())) {
      std::cout << buffer.data() << std::endl;
    }
    m_Context.reset();
    SHMLogger::free();
  }

private:
  std::unique_ptr<usvfs::HookContext> m_Context;
};

class USVFSTestAuto : public testing::Test
{
public:
  void SetUp()
  {
    auto params = defaultUsvfsParams();
    usvfsConnectVFS(params.get());
    SHMLogger::create("usvfs");
  }

  void TearDown()
  {
    usvfsDisconnectVFS();

    std::array<char, 1024> buffer;
    while (SHMLogger::instance().tryGet(buffer.data(), buffer.size())) {
      std::cout << buffer.data() << std::endl;
    }
    SHMLogger::free();
  }

private:
};

TEST_F(USVFSTest, CanResizeRedirectiontree)
{
  using usvfs::shared::MissingThrow;
  ASSERT_NO_THROW({
    usvfs::RedirectionTreeContainer container("treetest_shm", 1024);
    for (char i = 'a'; i <= 'z'; ++i) {
      for (char j = 'a'; j <= 'z'; ++j) {
        std::string name = std::string(R"(C:\temp\)") + i + j;
        container.addFile(name, usvfs::RedirectionDataLocal("gaga"), false);
      }
    }

    ASSERT_EQ("gaga", container->node("C:")
                          ->node("temp")
                          ->node("aa", MissingThrow)
                          ->data()
                          .linkTarget);
    ASSERT_EQ("gaga", container->node("C:")
                          ->node("temp")
                          ->node("az", MissingThrow)
                          ->data()
                          .linkTarget);
  });
}

/*
TEST_F(USVFSTest, CreateFileHookReportsCorrectErrorOnMissingFile)
{
  ASSERT_NO_THROW({
    USVFSParameters params;
    USVFSInitParameters(&params, "usvfs_test", true, LogLevel::Debug,
CrashDumpsType::None, ""); std::unique_ptr<usvfs::HookContext>
ctx(CreateHookContext(params, ::GetModuleHandle(nullptr))); HANDLE res =
usvfs::hook_CreateFileW(VIRTUAL_FILEW , GENERIC_READ , FILE_SHARE_READ |
FILE_SHARE_WRITE , nullptr , OPEN_EXISTING , FILE_ATTRIBUTE_NORMAL , nullptr);

    ASSERT_EQ(INVALID_HANDLE_VALUE, res);
    ASSERT_EQ(ERROR_FILE_NOT_FOUND, ::GetLastError());
  });
}
*/

/*
TEST_F(USVFSTestWithReroute, CreateFileHookRedirectsFile)
{
  ASSERT_NE(INVALID_HANDLE_VALUE
            , usvfs::hook_CreateFileW(VIRTUAL_FILEW
                                  , GENERIC_READ
                                  , FILE_SHARE_READ | FILE_SHARE_WRITE
                                  , nullptr
                                  , OPEN_EXISTING
                                  , FILE_ATTRIBUTE_NORMAL
                                  , nullptr));
}
*/

#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_PATH_NOT_FOUND
#define STATUS_OBJECT_PATH_NOT_FOUND ((NTSTATUS)0xC000003AL)
#endif

static DWORD queryHookedFileAttributes(LPCWSTR path)
{
  if (path == nullptr || path[0] == L'\0') {
    ::SetLastError(ERROR_INVALID_PARAMETER);
    return INVALID_FILE_ATTRIBUTES;
  }

  std::wstring ntPath;
  const std::wstring_view view(path);
  if (view.size() >= 4 && view[0] == L'\\' && view[2] == L'?' && view[3] == L'\\' &&
      (view[1] == L'?' || view[1] == L'\\')) {
    ntPath.assign(LR"(\??\)");
    ntPath.append(view.substr(4));
  } else if (view.size() >= 2 && view[0] == L'\\' && view[1] == L'\\') {
    ntPath.assign(LR"(\??\UNC\)");
    ntPath.append(view.substr(2));
  } else {
    ntPath.assign(LR"(\??\)");
    ntPath.append(view);
  }
  std::replace(ntPath.begin(), ntPath.end(), L'/', L'\\');

  UNICODE_STRING ustr{};
  ustr.Buffer        = ntPath.data();
  ustr.Length        = static_cast<USHORT>(ntPath.size() * sizeof(WCHAR));
  ustr.MaximumLength = ustr.Length;

  OBJECT_ATTRIBUTES oa{};
  oa.Length     = sizeof(oa);
  oa.ObjectName = &ustr;
  oa.Attributes = OBJ_CASE_INSENSITIVE;
  FILE_BASIC_INFORMATION fbi{};
  const NTSTATUS st = usvfs::hook_NtQueryAttributesFile(&oa, &fbi);
  if (st >= 0) {
    ::SetLastError(ERROR_SUCCESS);
    return fbi.FileAttributes;
  }
  if (st == STATUS_OBJECT_NAME_NOT_FOUND) {
    ::SetLastError(ERROR_FILE_NOT_FOUND);
  } else if (st == STATUS_OBJECT_PATH_NOT_FOUND) {
    ::SetLastError(ERROR_PATH_NOT_FOUND);
  } else {
    ::SetLastError(ERROR_GEN_FAILURE);
  }
  return INVALID_FILE_ATTRIBUTES;
}

TEST_F(USVFSTest, GetFileAttributesHookReportsCorrectErrorOnMissingFile)
{
  ASSERT_NO_THROW({
    try {
      auto params = defaultUsvfsParams();
      std::unique_ptr<usvfs::HookContext> ctx(
          usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
      DWORD res = queryHookedFileAttributes(VIRTUAL_FILEW);

      ASSERT_EQ(INVALID_FILE_ATTRIBUTES, res);
      ASSERT_EQ(ERROR_FILE_NOT_FOUND, ::GetLastError());
    } catch (const std::exception& e) {
      logger()->error("Exception: {}", e.what());
      throw;
    }
  });
}

TEST_F(USVFSTest, GetFileAttributesHookRedirectsFile)
{
  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  usvfs::RedirectionTreeContainer& tree = ctx->redirectionTable();

  tree.addFile(
      ush::string_cast<std::string>(VIRTUAL_FILEW, ush::CodePage::UTF8).c_str(),
      usvfs::RedirectionDataLocal(REAL_FILEA));

  ASSERT_EQ(::GetFileAttributesW(REAL_FILEW),
            queryHookedFileAttributes(VIRTUAL_FILEW));
}
/*
TEST_F(USVFSTest, GetFullPathNameOnRegularCurrentDirectory)
{
  USVFSParameters params;
  USVFSInitParameters(&params, "usvfs_test", true, LogLevel::Debug,
CrashDumpsType::None, ""); std::unique_ptr<usvfs::HookContext>
ctx(CreateHookContext(params, ::GetModuleHandle(nullptr)));

  std::wstring expected = winapi::wide::getCurrentDirectory() + L"\\filename.txt";

  DWORD bufferLength = 32767;
  std::unique_ptr<wchar_t[]> buffer(new wchar_t[bufferLength]);
  LPWSTR filePart = nullptr;

  DWORD res = usvfs::hook_GetFullPathNameW(L"filename.txt", bufferLength, buffer.get(),
&filePart);

  ASSERT_NE(0UL, res);
  ASSERT_EQ(expected, std::wstring(buffer.get()));
}*/

// small wrapper to call usvfs::hook_NtOpenFile with a path
//
// at some point in time, changes were made to USVFS such that calling a hooked
// function from a handle obtained from a non-hooked function would not work anymore,
// meaning that function such as CreateFileW that have no hook equivalent cannot
// be used to test hook functions
//
// this function is useful to simulate a CreateFileW by internally using the hook
// version of NtOpenFile
//
HANDLE hooked_NtOpenFile(LPCWSTR path, ACCESS_MASK accessMask, ULONG shareAccess,
                         ULONG openOptions)
{
  constexpr size_t BUFFER_SIZE = 2048;
  IO_STATUS_BLOCK statusBlock;
  OBJECT_ATTRIBUTES attributes;
  attributes.SecurityDescriptor       = 0;
  attributes.SecurityQualityOfService = 0;
  attributes.RootDirectory            = 0;
  attributes.Attributes               = 0;
  attributes.Length                   = sizeof(OBJECT_ATTRIBUTES);

  WCHAR stringBuffer[BUFFER_SIZE];
  UNICODE_STRING string;
  string.Buffer = stringBuffer;
  lstrcpyW(stringBuffer, L"\\??\\");
  lstrcatW(stringBuffer, path);
  string.Length         = static_cast<USHORT>(lstrlenW(stringBuffer) * 2);
  string.MaximumLength  = BUFFER_SIZE;
  attributes.ObjectName = &string;

  HANDLE ret = INVALID_HANDLE_VALUE;
  if (usvfs::hook_NtOpenFile(&ret, accessMask, &attributes, &statusBlock, shareAccess,
                             openOptions) != STATUS_SUCCESS) {
    return INVALID_HANDLE_VALUE;
  }

  return ret;
}

TEST_F(USVFSTest, NtQueryDirectoryFileRegularFile)
{
  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));

  HANDLE hdl =
      hooked_NtOpenFile(L"C:\\", FILE_GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
  ASSERT_NE(INVALID_HANDLE_VALUE, hdl);

  IO_STATUS_BLOCK status;
  char buffer[1024];

  usvfs::hook_NtQueryDirectoryFile(hdl, nullptr, nullptr, nullptr, &status, buffer,
                                   1024, FileDirectoryInformation, TRUE, nullptr, TRUE);

  ASSERT_EQ(STATUS_SUCCESS, status.Status);

  usvfs::hook_NtClose(hdl);
}

TEST_F(USVFSTest, NtQueryDirectoryFileFindsVirtualFile)
{
  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  usvfs::RedirectionTreeContainer& tree = ctx->redirectionTable();

  tree.addFile(L"C:\\np.exe", usvfs::RedirectionDataLocal(REAL_FILEA));

  HANDLE hdl =
      hooked_NtOpenFile(L"C:\\", FILE_GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
  ASSERT_NE(INVALID_HANDLE_VALUE, hdl);

  IO_STATUS_BLOCK status;
  char buffer[1024];

  usvfs::UnicodeString fileName(L"np.exe");

  usvfs::hook_NtQueryDirectoryFile(hdl, nullptr, nullptr, nullptr, &status, buffer,
                                   1024, FileDirectoryInformation, TRUE,
                                   static_cast<PUNICODE_STRING>(fileName), TRUE);

  FILE_DIRECTORY_INFORMATION* info =
      reinterpret_cast<FILE_DIRECTORY_INFORMATION*>(buffer);
  ASSERT_EQ(STATUS_SUCCESS, status.Status);
  ASSERT_EQ(0, wcscmp(info->FileName, L"np.exe"));

  usvfs::hook_NtClose(hdl);
}

TEST_F(USVFSTest, NtQueryDirectoryFileExVirtualFile)
{
  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  usvfs::RedirectionTreeContainer& tree = ctx->redirectionTable();

  tree.addFile(L"C:\\0123456789.txt", usvfs::RedirectionDataLocal(REAL_FILEA));
  tree.addFile(L"C:\\123456", usvfs::RedirectionDataLocal(REAL_FILEA));
  tree.addFile(L"C:\\abcdef", usvfs::RedirectionDataLocal(REAL_FILEA));
  tree.addFile(L"C:\\abcdefghijklmnopqrstuvwxyz.txt",
               usvfs::RedirectionDataLocal(REAL_FILEA));

  HANDLE hdl =
      hooked_NtOpenFile(L"C:\\", FILE_GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
  ASSERT_NE(INVALID_HANDLE_VALUE, hdl);

  IO_STATUS_BLOCK status;

  constexpr size_t BUFFER_SIZE = 2048;
  char buffer[BUFFER_SIZE];

  std::vector<std::wstring> foundFiles;
  while (usvfs::hook_NtQueryDirectoryFileEx(
             hdl, nullptr, nullptr, nullptr, &status, buffer, BUFFER_SIZE,
             FileFullDirectoryInformation, 0, nullptr) == STATUS_SUCCESS) {
    std::size_t offset = 0;
    while (offset < BUFFER_SIZE) {
      const auto* info = reinterpret_cast<FILE_FULL_DIR_INFORMATION*>(buffer + offset);
      foundFiles.emplace_back(info->FileName, info->FileNameLength / sizeof(wchar_t));

      if (info->NextEntryOffset == 0) {
        break;  // no more entries
      }

      offset += info->NextEntryOffset;
    }
  }

  ASSERT_THAT(foundFiles,
              ::testing::IsSupersetOf({L"0123456789.txt", L"123456", L"abcdef",
                                       L"abcdefghijklmnopqrstuvwxyz.txt"}));

  usvfs::hook_NtClose(hdl);
}

TEST_F(USVFSTest, NtQueryObjectVirtualFile)
{
  std::wstring c_drive_device;
  {
    // find the device path for C:
    HANDLE hdl = ::CreateFileW(
        L"C:\\", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    ASSERT_NE(INVALID_HANDLE_VALUE, hdl);

    char buffer[2048];
    ASSERT_EQ(STATUS_SUCCESS, ::NtQueryObject(hdl, ObjectNameInformation, buffer,
                                              sizeof(buffer), nullptr));

    OBJECT_NAME_INFORMATION* information =
        reinterpret_cast<OBJECT_NAME_INFORMATION*>(buffer);

    c_drive_device =
        std::wstring(information->Name.Buffer, information->Name.Length / 2);

    ::CloseHandle(hdl);
  }

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  usvfs::RedirectionTreeContainer& tree = ctx->redirectionTable();

  tree.addFile(L"C:\\np.exe", usvfs::RedirectionDataLocal(REAL_FILEA));

  HANDLE hdl = hooked_NtOpenFile(L"C:\\np.exe", FILE_GENERIC_READ,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 FILE_NON_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT);
  ASSERT_NE(INVALID_HANDLE_VALUE, hdl) << "last error=" << ::GetLastError();

  {
    char buffer[1024];
    IO_STATUS_BLOCK status;
    const auto res = usvfs::hook_NtQueryInformationFile(
        hdl, &status, buffer, sizeof(buffer), FileNameInformation);
    ASSERT_EQ(STATUS_SUCCESS, res);
    ASSERT_EQ(STATUS_SUCCESS, status.Status);

    FILE_NAME_INFORMATION* fileNameInfo =
        reinterpret_cast<FILE_NAME_INFORMATION*>(buffer);
    ASSERT_EQ(L"\\np.exe",
              std::wstring(fileNameInfo->FileName, fileNameInfo->FileNameLength / 2));
  }

  {
    char buffer[1024];
    IO_STATUS_BLOCK status;
    const auto res = usvfs::hook_NtQueryInformationFile(
        hdl, &status, buffer, sizeof(buffer), FileNormalizedNameInformation);
    ASSERT_EQ(STATUS_SUCCESS, res);
    ASSERT_EQ(STATUS_SUCCESS, status.Status);
    ASSERT_EQ(sizeof(ULONG) + 7 * 2, status.Information);

    FILE_NAME_INFORMATION* fileNameInfo =
        reinterpret_cast<FILE_NAME_INFORMATION*>(buffer);
    ASSERT_EQ(L"\\np.exe",
              std::wstring(fileNameInfo->FileName, fileNameInfo->FileNameLength / 2));
  }

  // buffer of size should be too small for the original path (\Windows\notepad.exe)
  // but not for \np.exe
  {
    // the required size should be sizeof(ULONG) + 7 * 2 but apparently that is
    // not enough for the CI so using 16 * 2 which should be large enough for
    // the hooked version, but still too short for the non-hooked one
    char buffer[sizeof(ULONG) + 7 * 2];
    IO_STATUS_BLOCK status;
    NTSTATUS res;

    res = ::NtQueryInformationFile(hdl, &status, buffer, sizeof(buffer),
                                   FileNameInformation);
    ASSERT_EQ(STATUS_BUFFER_OVERFLOW, res);
    ASSERT_EQ(STATUS_BUFFER_OVERFLOW, status.Status);

    res = usvfs::hook_NtQueryInformationFile(hdl, &status, buffer, sizeof(buffer),
                                             FileNameInformation);
    ASSERT_EQ(STATUS_SUCCESS, res);
    ASSERT_EQ(STATUS_SUCCESS, status.Status);
    ASSERT_EQ(sizeof(ULONG) + 7 * 2, status.Information);

    FILE_NAME_INFORMATION* fileNameInfo =
        reinterpret_cast<FILE_NAME_INFORMATION*>(buffer);
    ASSERT_EQ(L"\\np.exe",
              std::wstring(fileNameInfo->FileName, fileNameInfo->FileNameLength / 2));
  }

  {
    char buffer[2048];
    const auto res = usvfs::hook_NtQueryObject(hdl, ObjectNameInformation, buffer,
                                               sizeof(buffer), nullptr);
    ASSERT_EQ(STATUS_SUCCESS, res);

    OBJECT_NAME_INFORMATION* information =
        reinterpret_cast<OBJECT_NAME_INFORMATION*>(buffer);
    ASSERT_EQ(c_drive_device + L"np.exe",
              std::wstring(information->Name.Buffer,
                           information->Name.Length / sizeof(wchar_t)));
  }

  {
    // expected length is sizeof struct + size of path (in bytes), including the
    // null-character
    const auto expectedLength =
        sizeof(OBJECT_NAME_INFORMATION) + c_drive_device.size() * 2 + 12 + 2;
    ULONG requiredLength;
    NTSTATUS res;
    char buffer[2048];

    res =
        usvfs::hook_NtQueryObject(hdl, ObjectNameInformation, buffer,
                                  sizeof(OBJECT_NAME_INFORMATION) - 1, &requiredLength);
    ASSERT_EQ(STATUS_INFO_LENGTH_MISMATCH, res);
    ASSERT_EQ(expectedLength, requiredLength);

    res = usvfs::hook_NtQueryObject(hdl, ObjectNameInformation, buffer,
                                    sizeof(OBJECT_NAME_INFORMATION), &requiredLength);
    ASSERT_EQ(STATUS_BUFFER_OVERFLOW, res);
    ASSERT_EQ(expectedLength, requiredLength);
  }

  usvfs::hook_NtClose(hdl);
}

TEST_F(USVFSTestAuto, CannotCreateLinkToFileInNonexistantDirectory)
{
  ASSERT_EQ(FALSE, usvfsVirtualLinkFile(
                       REAL_FILEW, L"c:/this_directory_shouldnt_exist/np.exe", FALSE));
}

TEST_F(USVFSTestAuto, CanCreateMultipleLinks)
{
  static LPCWSTR outFile            = LR"(C:\np.exe)";
  static LPCWSTR outDir             = LR"(C:\logs)";
  static LPCWSTR outDirCanonizeTest = LR"(C:\.\not/../logs\.\a\.\b\.\c\..\.\..\.\..\)";
  ASSERT_EQ(TRUE, usvfsVirtualLinkFile(REAL_FILEW, outFile, 0));
  ASSERT_EQ(TRUE, usvfsVirtualLinkDirectoryStatic(REAL_DIRW, outDir, 0));

  // both file and dir exist and have the correct type
  ASSERT_NE(INVALID_FILE_ATTRIBUTES, queryHookedFileAttributes(outFile));
  ASSERT_NE(INVALID_FILE_ATTRIBUTES, queryHookedFileAttributes(outDir));
  ASSERT_EQ(0UL, queryHookedFileAttributes(outFile) & FILE_ATTRIBUTE_DIRECTORY);
  ASSERT_NE(0UL, queryHookedFileAttributes(outDir) & FILE_ATTRIBUTE_DIRECTORY);
  ASSERT_NE(0UL, queryHookedFileAttributes(outDirCanonizeTest) &
                     FILE_ATTRIBUTE_DIRECTORY);
}

#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_NAME_COLLISION
#define STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035L)
#endif

#ifndef InitializeObjectAttributes
#define InitializeObjectAttributes(p, n, a, r, s) \
  do {                                            \
    (p)->Length                   = sizeof(OBJECT_ATTRIBUTES); \
    (p)->RootDirectory            = (r);          \
    (p)->Attributes               = (a);          \
    (p)->ObjectName               = (n);          \
    (p)->SecurityDescriptor       = (s);          \
    (p)->SecurityQualityOfService = nullptr;      \
  } while (0)
#endif
#ifndef FILE_CREATE
#define FILE_CREATE 0x00000002
#endif
#ifndef FILE_OVERWRITE
#define FILE_OVERWRITE 0x00000004
#endif

TEST_F(USVFSTest, NtCreateFileExistingVirtualFileReturnsCollisionWithoutCreatingReal)
{
  const fs::path targetVirtual = fs::temp_directory_path() / "usvfs_tvfs_collision.txt";
  boost::system::error_code ec;
  fs::remove(targetVirtual, ec);

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  ctx->redirectionTable().addFile(targetVirtual, usvfs::RedirectionDataLocal(REAL_FILEA));

  std::wstring ntPath = LR"(\??\)" + targetVirtual.wstring();
  UNICODE_STRING ustr{};
  ustr.Buffer        = ntPath.data();
  ustr.Length        = static_cast<USHORT>(ntPath.size() * sizeof(WCHAR));
  ustr.MaximumLength = ustr.Length;

  OBJECT_ATTRIBUTES oa{};
  oa.Length     = sizeof(oa);
  oa.ObjectName = &ustr;
  oa.Attributes = OBJ_CASE_INSENSITIVE;
  IO_STATUS_BLOCK iosb{};
  HANDLE hFile = INVALID_HANDLE_VALUE;

  const NTSTATUS st = usvfs::hook_NtCreateFile(
      &hFile, GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, nullptr, FILE_ATTRIBUTE_NORMAL,
      FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_CREATE, FILE_SYNCHRONOUS_IO_NONALERT,
      nullptr, 0);
  EXPECT_EQ(STATUS_OBJECT_NAME_COLLISION, st);
  EXPECT_EQ(STATUS_OBJECT_NAME_COLLISION, iosb.Status);
  EXPECT_FALSE(fs::exists(targetVirtual));
  if (hFile != INVALID_HANDLE_VALUE && hFile != nullptr) {
    usvfs::hook_NtClose(hFile);
  }
}

TEST_F(USVFSTest, NtQueryAttributesFileConvertsPathNotFoundToNameNotFound)
{
  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  const std::wstring virtDir = LR"(C:\usvfs_tvfs_virtual_parent)";
  ctx->redirectionTable().addDirectory(virtDir,
                                       usvfs::RedirectionDataLocal(REAL_DIRA));

  std::wstring ntMissing = LR"(\??\C:\usvfs_tvfs_virtual_parent\no_such_file.esp)";
  UNICODE_STRING ustr{};
  ustr.Buffer        = ntMissing.data();
  ustr.Length        = static_cast<USHORT>(ntMissing.size() * sizeof(WCHAR));
  ustr.MaximumLength = ustr.Length;

  OBJECT_ATTRIBUTES oa{};
  oa.Length     = sizeof(oa);
  oa.ObjectName = &ustr;
  oa.Attributes = OBJ_CASE_INSENSITIVE;
  FILE_BASIC_INFORMATION fbi{};
  EXPECT_EQ(STATUS_OBJECT_NAME_NOT_FOUND, usvfs::hook_NtQueryAttributesFile(&oa, &fbi));
}

TEST_F(USVFSTest, NtOpenFileRelativeRootDirectoryAndNtQueryObjectReturnLength)
{
  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  ctx->redirectionTable().addFile(L"C:\\np.exe", usvfs::RedirectionDataLocal(REAL_FILEA));

  // Open C:\ as a tracked root directory handle and open np.exe relatively.
  std::wstring rootNt = LR"(\??\C:\)";
  UNICODE_STRING rootUstr{};
  rootUstr.Buffer        = rootNt.data();
  rootUstr.Length        = static_cast<USHORT>(rootNt.size() * sizeof(WCHAR));
  rootUstr.MaximumLength = rootUstr.Length;
  OBJECT_ATTRIBUTES rootOa{};
  InitializeObjectAttributes(&rootOa, &rootUstr, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
  IO_STATUS_BLOCK iosb{};
  HANDLE hRoot = INVALID_HANDLE_VALUE;
  ASSERT_EQ(STATUS_SUCCESS,
            usvfs::hook_NtOpenFile(&hRoot, FILE_LIST_DIRECTORY | SYNCHRONIZE, &rootOa,
                                   &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT));

  std::wstring relName = L"np.exe";
  UNICODE_STRING relUstr{};
  relUstr.Buffer        = relName.data();
  relUstr.Length        = static_cast<USHORT>(relName.size() * sizeof(WCHAR));
  relUstr.MaximumLength = relUstr.Length;
  OBJECT_ATTRIBUTES relOa{};
  InitializeObjectAttributes(&relOa, &relUstr, OBJ_CASE_INSENSITIVE, hRoot, nullptr);
  HANDLE hFile = INVALID_HANDLE_VALUE;
  ASSERT_EQ(STATUS_SUCCESS,
            usvfs::hook_NtOpenFile(&hFile, FILE_GENERIC_READ | SYNCHRONIZE, &relOa,
                                   &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   FILE_NON_DIRECTORY_FILE |
                                       FILE_SYNCHRONOUS_IO_NONALERT));

  // Probe ReturnLength with null buffer.
  ULONG probedLen = 0;
  const NTSTATUS probeSt = usvfs::hook_NtQueryObject(
      hFile, ObjectNameInformation, nullptr, 0, &probedLen);
  EXPECT_EQ(STATUS_INFO_LENGTH_MISMATCH, probeSt);
  EXPECT_GT(probedLen, sizeof(OBJECT_NAME_INFORMATION));

  // Full query must also populate ReturnLength on STATUS_SUCCESS.
  std::vector<char> buf(probedLen + 64, 0);
  ULONG actualLen = 0;
  ASSERT_EQ(STATUS_SUCCESS,
            usvfs::hook_NtQueryObject(hFile, ObjectNameInformation, buf.data(),
                                      static_cast<ULONG>(buf.size()), &actualLen));
  EXPECT_EQ(probedLen, actualLen);

  // Confirm untracked RootDirectory handle cleanly bypasses rather than crashing/rerouting.
  HANDLE hRawRoot = ::CreateFileW(
      L"C:\\Windows", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  ASSERT_NE(INVALID_HANDLE_VALUE, hRawRoot);
  std::wstring notepadRel = L"notepad.exe";
  UNICODE_STRING npUstr{};
  npUstr.Buffer        = notepadRel.data();
  npUstr.Length        = static_cast<USHORT>(notepadRel.size() * sizeof(WCHAR));
  npUstr.MaximumLength = npUstr.Length;
  OBJECT_ATTRIBUTES npOa{};
  InitializeObjectAttributes(&npOa, &npUstr, OBJ_CASE_INSENSITIVE, hRawRoot, nullptr);
  HANDLE hNotepad = INVALID_HANDLE_VALUE;
  EXPECT_EQ(STATUS_SUCCESS,
            usvfs::hook_NtOpenFile(&hNotepad, FILE_GENERIC_READ, &npOa, &iosb,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   FILE_NON_DIRECTORY_FILE));
  if (hNotepad != INVALID_HANDLE_VALUE && hNotepad != nullptr) {
    usvfs::hook_NtClose(hNotepad);
  }
  ::CloseHandle(hRawRoot);

  usvfs::hook_NtClose(hFile);
  usvfs::hook_NtClose(hRoot);
}

TEST_F(USVFSTest, NtCreateFileOverwriteTruncateExistingSucceeds)
{
  const fs::path realFile = fs::temp_directory_path() / "usvfs_tvfs_overwrite.txt";
  {
    std::ofstream ofs(realFile.string(), std::ios::binary | std::ios::trunc);
    ofs << "hello-world-initial-content";
  }

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));

  std::wstring ntPath = LR"(\??\)" + realFile.wstring();
  UNICODE_STRING ustr{};
  ustr.Buffer        = ntPath.data();
  ustr.Length        = static_cast<USHORT>(ntPath.size() * sizeof(WCHAR));
  ustr.MaximumLength = ustr.Length;

  OBJECT_ATTRIBUTES oa{};
  oa.Length     = sizeof(oa);
  oa.ObjectName = &ustr;
  oa.Attributes = OBJ_CASE_INSENSITIVE;
  IO_STATUS_BLOCK iosb{};
  HANDLE hFile = INVALID_HANDLE_VALUE;

  const NTSTATUS st = usvfs::hook_NtCreateFile(
      &hFile, GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, nullptr, FILE_ATTRIBUTE_NORMAL,
      FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OVERWRITE, FILE_SYNCHRONOUS_IO_NONALERT,
      nullptr, 0);
  EXPECT_EQ(STATUS_SUCCESS, st);
  if (hFile != INVALID_HANDLE_VALUE && hFile != nullptr) {
    usvfs::hook_NtClose(hFile);
  }
  boost::system::error_code ec;
  fs::remove(realFile, ec);
}

TEST_F(USVFSTest, MoveFileExWDelayUntilRebootNullDestinationDoesNotCrash)
{
  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));

  // Use a non-existent path so no persistent reboot rename entry is registered.
  const wchar_t* missingSrc = L"C:\\usvfs_nonexistent_delay_reboot_file.tmp";
  EXPECT_FALSE(usvfs::hook_MoveFileExW(missingSrc, nullptr,
                                       MOVEFILE_DELAY_UNTIL_REBOOT));
}

TEST_F(USVFSTest, CopyFile2FailIfExistsReturnsHResultFileExists)
{
  const fs::path targetVirtual = fs::temp_directory_path() / "usvfs_tvfs_copy2_exists.txt";
  boost::system::error_code ec;
  fs::remove(targetVirtual, ec);

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  ctx->redirectionTable().addFile(targetVirtual, usvfs::RedirectionDataLocal(REAL_FILEA));

  COPYFILE2_EXTENDED_PARAMETERS ext{};
  ext.dwSize      = sizeof(ext);
  ext.dwCopyFlags = COPY_FILE_FAIL_IF_EXISTS;

  const HRESULT hr =
      usvfs::hook_CopyFile2(REAL_FILEW, targetVirtual.c_str(), &ext);
  EXPECT_EQ(HRESULT_FROM_WIN32(ERROR_FILE_EXISTS), hr);
  EXPECT_FALSE(fs::exists(targetVirtual));
}

TEST_F(USVFSTest, NullPointerHookGuardsDoNotCrash)
{
  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));

  EXPECT_EQ(0u, usvfs::hook_GetFullPathNameA(nullptr, 0, nullptr, nullptr));
  EXPECT_EQ(0u, usvfs::hook_GetFullPathNameW(nullptr, 0, nullptr, nullptr));
  EXPECT_FALSE(usvfs::hook_MoveFileA(nullptr, nullptr));
  EXPECT_FALSE(usvfs::hook_MoveFileA("C:\\missing.txt", nullptr));
  EXPECT_EQ(nullptr, usvfs::hook_LoadLibraryExA(nullptr, nullptr, 0));
  EXPECT_FALSE(usvfs::hook_SetCurrentDirectoryW(nullptr));
}

TEST_F(USVFSTest, GetFullPathNameRootedDrivelessUsesVirtualCwdDrive)
{
  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  ASSERT_TRUE(ctx->processState().currentDirectory().set(LR"(C:\Games\VirtualDir)"));

  WCHAR out[MAX_PATH]{};
  const DWORD len =
      usvfs::hook_GetFullPathNameW(LR"(\Windows\notepad.exe)", MAX_PATH, out, nullptr);
  ASSERT_GT(len, 0u);
  EXPECT_EQ(std::wstring(LR"(C:\Windows\notepad.exe)"), std::wstring(out, len));
}

TEST_F(USVFSTest, FindFirstFileExWTrailingSlashSetsErrorFileNotFound)
{
  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));

  WIN32_FIND_DATAW fd{};
  ::SetLastError(ERROR_SUCCESS);
  const HANDLE h = usvfs::hook_FindFirstFileExW(
      LR"(C:\Windows\)", FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
  EXPECT_EQ(INVALID_HANDLE_VALUE, h);
  EXPECT_EQ(ERROR_FILE_NOT_FOUND, ::GetLastError());
}

TEST_F(USVFSTest, SetCurrentDirectoryWVirtualizesVirtualOnlyDirectory)
{
  const fs::path origCwd = fs::current_path();
  const fs::path virtDir =
      fs::temp_directory_path() / "usvfs_tvfs_virtual_only_cwd_dir";
  boost::system::error_code ec;
  fs::remove_all(virtDir, ec);
  ASSERT_FALSE(fs::exists(virtDir));

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  ctx->redirectionTable().addDirectory(virtDir,
                                       usvfs::RedirectionDataLocal(REAL_DIRA));

  ASSERT_TRUE(usvfs::hook_SetCurrentDirectoryW(virtDir.c_str()));
  EXPECT_TRUE(ctx->processState().currentDirectory().isVirtualized());

  // Restore original working directory cleanly.
  ::SetCurrentDirectoryW(origCwd.c_str());
}

int main(int argc, char** argv)
{
  using namespace test;

  auto dllPath = path_of_usvfs_lib(platform_dependant_executable("usvfs", "dll"));
  ScopedLoadLibrary loadDll(dllPath.c_str());
  if (!loadDll) {
    std::wcerr << L"failed to load usvfs dll: " << dllPath.c_str() << L", "
               << GetLastError() << std::endl;
    return 1;
  }

  // note: this makes the logger available only to functions statically linked to the
  // test binary, not those called in the dll
  auto logger = spdlog::stdout_logger_mt("usvfs");
  logger->set_level(spdlog::level::warn);
  testing::InitGoogleTest(&argc, argv);
  int res = RUN_ALL_TESTS();

  return res;
}
