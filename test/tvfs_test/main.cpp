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

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include <boost/interprocess/shared_memory_object.hpp>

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

namespace
{

std::atomic<uint32_t> g_UniqueId{0};

std::string uniqueInstanceName(const char* prefix)
{
  return std::string(prefix) + "_" + std::to_string(::GetCurrentProcessId()) + "_" +
         std::to_string(g_UniqueId.fetch_add(1, std::memory_order_relaxed));
}

struct TempDirGuard
{
  std::filesystem::path path;
  explicit TempDirGuard(const char* tag)
      : path(std::filesystem::temp_directory_path() / uniqueInstanceName(tag))
  {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    std::filesystem::create_directories(path, ec);
  }
  ~TempDirGuard()
  {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};

struct CwdGuard
{
  std::wstring origCwd;
  CwdGuard() : origCwd(winapi::wide::getCurrentDirectory()) {}
  ~CwdGuard()
  {
    if (!origCwd.empty()) {
      ::SetCurrentDirectoryW(origCwd.c_str());
    }
  }
};

struct FileApisAnsiGuard
{
  bool wasAnsi;
  FileApisAnsiGuard() : wasAnsi(::AreFileApisANSI() != FALSE) {}
  ~FileApisAnsiGuard()
  {
    if (wasAnsi) {
      ::SetFileApisToANSI();
    } else {
      ::SetFileApisToOEM();
    }
  }
};

struct ShmRemoveGuard
{
  std::string baseName;
  explicit ShmRemoveGuard(std::string name) : baseName(std::move(name)) {}
  ~ShmRemoveGuard()
  {
    for (int i = 1; i <= 16; ++i) {
      boost::interprocess::shared_memory_object::remove(
          (baseName + "_" + std::to_string(i)).c_str());
    }
    boost::interprocess::shared_memory_object::remove(baseName.c_str());
  }
};

void writeTextFile(const std::filesystem::path& filePath, const std::string& content)
{
  std::filesystem::create_directories(filePath.parent_path());
  std::ofstream ofs(filePath, std::ios::binary | std::ios::trunc);
  ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
}

std::string readHandleBytes(HANDLE h)
{
  std::string out;
  char buf[256];
  DWORD bytesRead = 0;
  while (::ReadFile(h, buf, static_cast<DWORD>(sizeof(buf)), &bytesRead, nullptr) &&
         bytesRead > 0) {
    out.append(buf, bytesRead);
  }
  return out;
}

std::wstring toNtPath(const std::wstring& winPath)
{
  std::wstring ntPath;
  const std::wstring_view view(winPath);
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
  return ntPath;
}

struct LocalFileStatInformation
{
  LARGE_INTEGER FileId;
  LARGE_INTEGER CreationTime;
  LARGE_INTEGER LastAccessTime;
  LARGE_INTEGER LastWriteTime;
  LARGE_INTEGER ChangeTime;
  LARGE_INTEGER AllocationSize;
  LARGE_INTEGER EndOfFile;
  ULONG FileAttributes;
  ULONG ReparseTag;
  ULONG NumberOfLinks;
  ACCESS_MASK EffectiveAccess;
};

}  // namespace

auto defaultUsvfsParams(const char* instanceName = nullptr)
{
  static thread_local std::string s_LastInstance;
  if (instanceName == nullptr) {
    s_LastInstance = uniqueInstanceName("usvfs_test");
    instanceName   = s_LastInstance.c_str();
  }

  std::unique_ptr<usvfsParameters, decltype(&usvfsFreeParameters)> parameters{
      usvfsCreateParameters(), &usvfsFreeParameters};

  usvfsSetInstanceName(parameters.get(), instanceName);
  usvfsSetDebugMode(parameters.get(), true);
  usvfsSetLogLevel(parameters.get(), LogLevel::Debug);
  usvfsSetCrashDumpType(parameters.get(), CrashDumpsType::None);
  usvfsSetCrashDumpPath(parameters.get(), "");

  return parameters;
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
    SHMLogger::create("usvfs");
    usvfsInitLogging();
    auto params = defaultUsvfsParams();
    ASSERT_TRUE(usvfsCreateVFS(params.get()));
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
  const std::string shmName = uniqueInstanceName("treetest_shm");
  ShmRemoveGuard cleanup(shmName);
  ASSERT_NO_THROW({
    usvfs::RedirectionTreeContainer container(shmName, 1024);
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

  ASSERT_EQ(::GetFileAttributesW(REAL_FILEW), queryHookedFileAttributes(VIRTUAL_FILEW));
}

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

  IO_STATUS_BLOCK status{};
  char buffer[1024]{};

  const NTSTATUS ret =
      usvfs::hook_NtQueryDirectoryFile(hdl, nullptr, nullptr, nullptr, &status, buffer,
                                       static_cast<ULONG>(sizeof(buffer)),
                                       FileDirectoryInformation, TRUE, nullptr, TRUE);

  ASSERT_EQ(STATUS_SUCCESS, ret);
  ASSERT_EQ(STATUS_SUCCESS, status.Status);
  const auto* info = reinterpret_cast<const FILE_DIRECTORY_INFORMATION*>(buffer);
  ASSERT_GT(info->FileNameLength, 0u);
  const std::wstring_view entryName(info->FileName,
                                    info->FileNameLength / sizeof(WCHAR));
  ASSERT_FALSE(entryName.empty());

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

  IO_STATUS_BLOCK status{};
  char buffer[1024]{};

  usvfs::UnicodeString fileName(L"np.exe");

  const NTSTATUS ret = usvfs::hook_NtQueryDirectoryFile(
      hdl, nullptr, nullptr, nullptr, &status, buffer,
      static_cast<ULONG>(sizeof(buffer)), FileDirectoryInformation, TRUE,
      static_cast<PUNICODE_STRING>(fileName), TRUE);

  const auto* info = reinterpret_cast<const FILE_DIRECTORY_INFORMATION*>(buffer);
  ASSERT_EQ(STATUS_SUCCESS, ret);
  ASSERT_EQ(STATUS_SUCCESS, status.Status);
  ASSERT_EQ(std::wstring_view(L"np.exe"),
            std::wstring_view(info->FileName, info->FileNameLength / sizeof(WCHAR)));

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
  ASSERT_NE(0UL,
            queryHookedFileAttributes(outDirCanonizeTest) & FILE_ATTRIBUTE_DIRECTORY);
}

#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_NAME_COLLISION
#define STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035L)
#endif

#ifndef InitializeObjectAttributes
#define InitializeObjectAttributes(p, n, a, r, s)                                      \
  do {                                                                                 \
    (p)->Length                   = sizeof(OBJECT_ATTRIBUTES);                         \
    (p)->RootDirectory            = (r);                                               \
    (p)->Attributes               = (a);                                               \
    (p)->ObjectName               = (n);                                               \
    (p)->SecurityDescriptor       = (s);                                               \
    (p)->SecurityQualityOfService = nullptr;                                           \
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
  ctx->redirectionTable().addFile(targetVirtual,
                                  usvfs::RedirectionDataLocal(REAL_FILEA));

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
  ctx->redirectionTable().addDirectory(virtDir, usvfs::RedirectionDataLocal(REAL_DIRA));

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
  ctx->redirectionTable().addFile(L"C:\\np.exe",
                                  usvfs::RedirectionDataLocal(REAL_FILEA));

  // Open C:\ as a tracked root directory handle and open np.exe relatively.
  std::wstring rootNt = LR"(\??\C:\)";
  UNICODE_STRING rootUstr{};
  rootUstr.Buffer        = rootNt.data();
  rootUstr.Length        = static_cast<USHORT>(rootNt.size() * sizeof(WCHAR));
  rootUstr.MaximumLength = rootUstr.Length;
  OBJECT_ATTRIBUTES rootOa{};
  InitializeObjectAttributes(&rootOa, &rootUstr, OBJ_CASE_INSENSITIVE, nullptr,
                             nullptr);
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
  ASSERT_EQ(
      STATUS_SUCCESS,
      usvfs::hook_NtOpenFile(&hFile, FILE_GENERIC_READ | SYNCHRONIZE, &relOa, &iosb,
                             FILE_SHARE_READ | FILE_SHARE_WRITE,
                             FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT));

  // Probe ReturnLength with null buffer.
  ULONG probedLen = 0;
  const NTSTATUS probeSt =
      usvfs::hook_NtQueryObject(hFile, ObjectNameInformation, nullptr, 0, &probedLen);
  EXPECT_EQ(STATUS_INFO_LENGTH_MISMATCH, probeSt);
  EXPECT_GT(probedLen, sizeof(OBJECT_NAME_INFORMATION));

  // Full query must also populate ReturnLength on STATUS_SUCCESS.
  std::vector<char> buf(probedLen + 64, 0);
  ULONG actualLen = 0;
  ASSERT_EQ(STATUS_SUCCESS,
            usvfs::hook_NtQueryObject(hFile, ObjectNameInformation, buf.data(),
                                      static_cast<ULONG>(buf.size()), &actualLen));
  EXPECT_EQ(probedLen, actualLen);

  // Confirm untracked RootDirectory handle cleanly bypasses rather than
  // crashing/rerouting.
  HANDLE hRawRoot =
      ::CreateFileW(L"C:\\Windows", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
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

  // MoveFileExW(..., nullptr, MOVEFILE_DELAY_UNTIL_REBOOT) fails with
  // ERROR_ACCESS_DENIED for non-elevated callers, and succeeds (TRUE) for
  // elevated/Admin callers even on nonexistent paths. In both cases the hook
  // must not crash on nullptr lpNewFileName and must leave the VFS tree intact.
  const wchar_t* missingSrc = L"C:\\usvfs_nonexistent_delay_reboot_file.tmp";
  ::SetLastError(ERROR_SUCCESS);
  const BOOL missingRes =
      usvfs::hook_MoveFileExW(missingSrc, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
  if (!missingRes) {
    EXPECT_NE(ERROR_SUCCESS, ::GetLastError());
  }

  const wchar_t* virtPath = L"C:\\usvfs_virtual_delay_reboot_file.tmp";
  ctx->redirectionTable().addFile(
      virtPath,
      usvfs::RedirectionDataLocal(R"(C:\usvfs_nonexistent_backing_delay_reboot.tmp)"));
  ::SetLastError(ERROR_SUCCESS);
  const BOOL virtRes =
      usvfs::hook_MoveFileExW(virtPath, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
  if (!virtRes) {
    EXPECT_NE(ERROR_SUCCESS, ::GetLastError());
  }

  bool stillMapped = false;
  ctx->redirectionTable().withReadLock([&]() {
    stillMapped = (ctx->redirectionTable()->findNodeRaw(ush::string_cast<std::string>(
                       virtPath, ush::CodePage::UTF8)) != nullptr);
  });
  EXPECT_TRUE(stillMapped);
}

TEST_F(USVFSTest, CopyFile2FailIfExistsReturnsHResultFileExists)
{
  const fs::path targetVirtual =
      fs::temp_directory_path() / "usvfs_tvfs_copy2_exists.txt";
  boost::system::error_code ec;
  fs::remove(targetVirtual, ec);

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  ctx->redirectionTable().addFile(targetVirtual,
                                  usvfs::RedirectionDataLocal(REAL_FILEA));

  COPYFILE2_EXTENDED_PARAMETERS ext{};
  ext.dwSize      = sizeof(ext);
  ext.dwCopyFlags = COPY_FILE_FAIL_IF_EXISTS;

  const HRESULT hr = usvfs::hook_CopyFile2(REAL_FILEW, targetVirtual.c_str(), &ext);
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
  const HANDLE h = usvfs::hook_FindFirstFileExW(LR"(C:\Windows\)", FindExInfoBasic, &fd,
                                                FindExSearchNameMatch, nullptr, 0);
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
  ctx->redirectionTable().addDirectory(virtDir, usvfs::RedirectionDataLocal(REAL_DIRA));

  ASSERT_TRUE(usvfs::hook_SetCurrentDirectoryW(virtDir.c_str()));
  EXPECT_TRUE(ctx->processState().currentDirectory().isVirtualized());

  // Restore original working directory cleanly.
  ::SetCurrentDirectoryW(origCwd.c_str());
}

TEST_F(USVFSTest, NtSetInformationFileDispositionDeleteAndCancel)
{
  TempDirGuard temp("usvfs_tvfs_disp");
  const std::filesystem::path realFile = temp.path / L"backing.txt";
  const std::filesystem::path virtFile = temp.path / L"virtual_disp.txt";
  writeTextFile(realFile, "keep-until-delete");

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  const std::string virtUtf8 =
      ush::string_cast<std::string>(virtFile.wstring(), ush::CodePage::UTF8);
  const std::string realUtf8 =
      ush::string_cast<std::string>(realFile.wstring(), ush::CodePage::UTF8);
  ctx->redirectionTable().addFile(virtUtf8, usvfs::RedirectionDataLocal(realUtf8));

  // Open, mark DeleteFile = TRUE, then cancel DeleteFile = FALSE before close.
  HANDLE hFile =
      hooked_NtOpenFile(virtFile.c_str(), FILE_GENERIC_READ | DELETE | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
  ASSERT_NE(INVALID_HANDLE_VALUE, hFile);

  IO_STATUS_BLOCK iosb{};
  FILE_DISPOSITION_INFORMATION disp{};
  disp.DeleteFile = TRUE;
  ASSERT_EQ(STATUS_SUCCESS, usvfs::hook_NtSetInformationFile(
                                hFile, &iosb, &disp, static_cast<ULONG>(sizeof(disp)),
                                FileDispositionInformation));
  disp.DeleteFile = FALSE;
  ASSERT_EQ(STATUS_SUCCESS, usvfs::hook_NtSetInformationFile(
                                hFile, &iosb, &disp, static_cast<ULONG>(sizeof(disp)),
                                FileDispositionInformation));
  usvfs::hook_NtClose(hFile);

  EXPECT_TRUE(std::filesystem::exists(realFile));
  bool mappedAfterCancel = false;
  ctx->redirectionTable().withReadLock([&]() {
    mappedAfterCancel = (ctx->redirectionTable()->findNodeRaw(virtUtf8) != nullptr);
  });
  EXPECT_TRUE(mappedAfterCancel);

  // Reopen, set DeleteFile = TRUE, and close: mapping must be removed and file deleted.
  hFile = hooked_NtOpenFile(virtFile.c_str(), FILE_GENERIC_READ | DELETE | SYNCHRONIZE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
  ASSERT_NE(INVALID_HANDLE_VALUE, hFile);

  disp.DeleteFile = TRUE;
  ASSERT_EQ(STATUS_SUCCESS, usvfs::hook_NtSetInformationFile(
                                hFile, &iosb, &disp, static_cast<ULONG>(sizeof(disp)),
                                FileDispositionInformation));
  usvfs::hook_NtClose(hFile);

  bool mappedAfterDelete = false;
  ctx->redirectionTable().withReadLock([&]() {
    mappedAfterDelete = (ctx->redirectionTable()->findNodeRaw(virtUtf8) != nullptr);
  });
  EXPECT_FALSE(mappedAfterDelete);
  EXPECT_FALSE(std::filesystem::exists(realFile));
}

TEST_F(USVFSTest, NtSetInformationFileRenameVirtualToVirtual)
{
  TempDirGuard temp("usvfs_tvfs_ren");
  const std::filesystem::path overwriteDir = temp.path / L"overwrite";
  const std::filesystem::path mountDir     = temp.path / L"mount";
  std::filesystem::create_directories(overwriteDir);
  std::filesystem::create_directories(mountDir);

  const std::filesystem::path srcReal      = temp.path / L"src_real.txt";
  const std::filesystem::path existingReal = temp.path / L"existing_real.txt";
  writeTextFile(srcReal, "src-payload");
  writeTextFile(existingReal, "existing-payload");

  const std::filesystem::path srcVirt      = mountDir / L"src.txt";
  const std::filesystem::path existingVirt = mountDir / L"existing.txt";
  const std::filesystem::path freshVirt    = mountDir / L"fresh.txt";

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  ctx->redirectionTable().addDirectory(
      ush::string_cast<std::string>(mountDir.wstring() + L"\\", ush::CodePage::UTF8),
      usvfs::RedirectionDataLocal(ush::string_cast<std::string>(
          overwriteDir.wstring() + L"\\", ush::CodePage::UTF8)),
      ush::FLAG_CREATETARGET, true);

  const std::string srcVirtU8 =
      ush::string_cast<std::string>(srcVirt.wstring(), ush::CodePage::UTF8);
  const std::string existingVirtU8 =
      ush::string_cast<std::string>(existingVirt.wstring(), ush::CodePage::UTF8);
  const std::string freshVirtU8 =
      ush::string_cast<std::string>(freshVirt.wstring(), ush::CodePage::UTF8);

  ctx->redirectionTable().addFile(
      srcVirtU8, usvfs::RedirectionDataLocal(ush::string_cast<std::string>(
                     srcReal.wstring(), ush::CodePage::UTF8)));
  ctx->redirectionTable().addFile(
      existingVirtU8, usvfs::RedirectionDataLocal(ush::string_cast<std::string>(
                          existingReal.wstring(), ush::CodePage::UTF8)));

  auto makeRenameBuf = [](const std::wstring& ntDest, BOOLEAN replaceIfExists) {
    const size_t nameBytes = ntDest.size() * sizeof(WCHAR);
    std::vector<uint8_t> buf(offsetof(FILE_RENAME_INFORMATION, FileName) + nameBytes,
                             0);
    auto* ri            = reinterpret_cast<FILE_RENAME_INFORMATION*>(buf.data());
    ri->ReplaceIfExists = replaceIfExists;
    ri->RootDirectory   = nullptr;
    ri->FileNameLength  = static_cast<ULONG>(nameBytes);
    std::memcpy(ri->FileName, ntDest.data(), nameBytes);
    return buf;
  };

  HANDLE hFile =
      hooked_NtOpenFile(srcVirt.c_str(), DELETE | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
  ASSERT_NE(INVALID_HANDLE_VALUE, hFile);

  IO_STATUS_BLOCK iosb{};
  auto collisionBuf = makeRenameBuf(toNtPath(existingVirt.wstring()), FALSE);
  EXPECT_EQ(STATUS_OBJECT_NAME_COLLISION,
            usvfs::hook_NtSetInformationFile(hFile, &iosb, collisionBuf.data(),
                                             static_cast<ULONG>(collisionBuf.size()),
                                             FileRenameInformation));

  auto replaceBuf = makeRenameBuf(toNtPath(existingVirt.wstring()), TRUE);
  ASSERT_EQ(STATUS_SUCCESS,
            usvfs::hook_NtSetInformationFile(hFile, &iosb, replaceBuf.data(),
                                             static_cast<ULONG>(replaceBuf.size()),
                                             FileRenameInformation));

  auto freshBuf = makeRenameBuf(toNtPath(freshVirt.wstring()), FALSE);
  ASSERT_EQ(STATUS_SUCCESS,
            usvfs::hook_NtSetInformationFile(hFile, &iosb, freshBuf.data(),
                                             static_cast<ULONG>(freshBuf.size()),
                                             FileRenameInformation));
  usvfs::hook_NtClose(hFile);

  bool hasSrc      = false;
  bool hasExisting = false;
  bool hasFresh    = false;
  ctx->redirectionTable().withReadLock([&]() {
    hasSrc      = (ctx->redirectionTable()->findNodeRaw(srcVirtU8) != nullptr);
    hasExisting = (ctx->redirectionTable()->findNodeRaw(existingVirtU8) != nullptr);
    hasFresh    = (ctx->redirectionTable()->findNodeRaw(freshVirtU8) != nullptr);
  });
  EXPECT_FALSE(hasSrc);
  EXPECT_FALSE(hasExisting);
  EXPECT_TRUE(hasFresh);
}

TEST_F(USVFSTest, NtDeleteFileVirtualAndMissing)
{
  TempDirGuard temp("usvfs_tvfs_ntdel");
  const std::filesystem::path realFile    = temp.path / L"del_real.txt";
  const std::filesystem::path virtFile    = temp.path / L"del_virt.txt";
  const std::filesystem::path missingFile = temp.path / L"no_such_virt.txt";
  writeTextFile(realFile, "delete-me");

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  const std::string virtU8 =
      ush::string_cast<std::string>(virtFile.wstring(), ush::CodePage::UTF8);
  ctx->redirectionTable().addFile(
      virtU8, usvfs::RedirectionDataLocal(ush::string_cast<std::string>(
                  realFile.wstring(), ush::CodePage::UTF8)));

  std::wstring ntVirt = toNtPath(virtFile.wstring());
  UNICODE_STRING uVirt{};
  uVirt.Buffer        = ntVirt.data();
  uVirt.Length        = static_cast<USHORT>(ntVirt.size() * sizeof(WCHAR));
  uVirt.MaximumLength = uVirt.Length;
  OBJECT_ATTRIBUTES oaVirt{};
  InitializeObjectAttributes(&oaVirt, &uVirt, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
  ASSERT_EQ(STATUS_SUCCESS, usvfs::hook_NtDeleteFile(&oaVirt));

  bool stillMapped = false;
  ctx->redirectionTable().withReadLock([&]() {
    stillMapped = (ctx->redirectionTable()->findNodeRaw(virtU8) != nullptr);
  });
  EXPECT_FALSE(stillMapped);
  EXPECT_FALSE(std::filesystem::exists(realFile));

  std::wstring ntMissing = toNtPath(missingFile.wstring());
  UNICODE_STRING uMiss{};
  uMiss.Buffer        = ntMissing.data();
  uMiss.Length        = static_cast<USHORT>(ntMissing.size() * sizeof(WCHAR));
  uMiss.MaximumLength = uMiss.Length;
  OBJECT_ATTRIBUTES oaMiss{};
  InitializeObjectAttributes(&oaMiss, &uMiss, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
  EXPECT_EQ(STATUS_OBJECT_NAME_NOT_FOUND, usvfs::hook_NtDeleteFile(&oaMiss));
}

TEST_F(USVFSTest, NtQueryInformationByNameVirtualFile)
{
  ntdll_declarations_init();
  if (::NtQueryInformationByName == nullptr) {
    GTEST_SKIP() << "NtQueryInformationByName unavailable on this OS";
  }

  TempDirGuard temp("usvfs_tvfs_qname");
  const std::filesystem::path realFile = temp.path / L"stat_real.bin";
  const std::filesystem::path virtFile = temp.path / L"stat_virt.bin";
  const std::string payload            = "0123456789abcdef";
  writeTextFile(realFile, payload);

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  ctx->redirectionTable().addFile(
      ush::string_cast<std::string>(virtFile.wstring(), ush::CodePage::UTF8),
      usvfs::RedirectionDataLocal(
          ush::string_cast<std::string>(realFile.wstring(), ush::CodePage::UTF8)));

  std::wstring ntVirt = toNtPath(virtFile.wstring());
  UNICODE_STRING uVirt{};
  uVirt.Buffer        = ntVirt.data();
  uVirt.Length        = static_cast<USHORT>(ntVirt.size() * sizeof(WCHAR));
  uVirt.MaximumLength = uVirt.Length;
  OBJECT_ATTRIBUTES oa{};
  InitializeObjectAttributes(&oa, &uVirt, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

  IO_STATUS_BLOCK iosb{};
  LocalFileStatInformation statInfo{};
  constexpr auto kFileStatInformation = static_cast<FILE_INFORMATION_CLASS>(68);
  const NTSTATUS st                   = usvfs::hook_NtQueryInformationByName(
      &oa, &iosb, &statInfo, static_cast<ULONG>(sizeof(statInfo)),
      kFileStatInformation);
  ASSERT_EQ(STATUS_SUCCESS, st);
  EXPECT_EQ(static_cast<LONGLONG>(payload.size()), statInfo.EndOfFile.QuadPart);
  EXPECT_EQ(0UL, statInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY);
}

TEST_F(USVFSTestAuto, PassthroughDirWithAndWithoutSkipFilters)
{
  TempDirGuard temp("usvfs_tvfs_skip");
  // NTFS cannot hold a file and directory named ".git" in the same folder, so
  // mount_a exercises dir ".git" + file "hidden.mohidden" + dir "dir.mohidden",
  // and mount_b exercises file ".git" + normal file "keep2.txt".
  const std::filesystem::path modA   = temp.path / L"mod_a";
  const std::filesystem::path modB   = temp.path / L"mod_b";
  const std::filesystem::path mountA = temp.path / L"virtual_mount_a";
  const std::filesystem::path mountB = temp.path / L"virtual_mount_b";
  writeTextFile(modA / L"keep.txt", "keep");
  writeTextFile(modA / L"hidden.mohidden", "hide");
  std::filesystem::create_directories(modA / L".git");
  std::filesystem::create_directories(modA / L"dir.mohidden");
  writeTextFile(modB / L".git", "file-git");
  writeTextFile(modB / L"keep2.txt", "keep2");

  auto enumDir = [](const std::filesystem::path& dirPath) {
    std::vector<std::wstring> names;
    HANDLE hDir =
        hooked_NtOpenFile(dirPath.c_str(), FILE_LIST_DIRECTORY | SYNCHRONIZE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          FILE_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT |
                              FILE_SYNCHRONOUS_IO_NONALERT);
    if (hDir == INVALID_HANDLE_VALUE) {
      return names;
    }
    std::array<uint8_t, 4096> buf{};
    IO_STATUS_BLOCK iosb{};
    BOOLEAN restart = TRUE;
    for (;;) {
      const NTSTATUS st = usvfs::hook_NtQueryDirectoryFile(
          hDir, nullptr, nullptr, nullptr, &iosb, buf.data(),
          static_cast<ULONG>(buf.size()), FileDirectoryInformation, FALSE, nullptr,
          restart);
      restart = FALSE;
      if (st != STATUS_SUCCESS || iosb.Information == 0) {
        break;
      }
      size_t offset = 0;
      while (offset < iosb.Information) {
        const auto* info =
            reinterpret_cast<const FILE_DIRECTORY_INFORMATION*>(buf.data() + offset);
        std::wstring name(info->FileName, info->FileNameLength / sizeof(WCHAR));
        if (name != L"." && name != L"..") {
          names.push_back(std::move(name));
        }
        if (info->NextEntryOffset == 0 ||
            info->NextEntryOffset > iosb.Information - offset) {
          break;
        }
        offset += info->NextEntryOffset;
      }
    }
    usvfs::hook_NtClose(hDir);
    return names;
  };

  // Phase 1: without skip filters, every entry passes through.
  usvfsClearSkipFileSuffixes();
  usvfsClearSkipDirectories();
  ASSERT_TRUE(usvfsVirtualLinkDirectoryStatic(modA.c_str(), mountA.c_str(),
                                              LINKFLAG_RECURSIVE));
  ASSERT_TRUE(usvfsVirtualLinkDirectoryStatic(modB.c_str(), mountB.c_str(),
                                              LINKFLAG_RECURSIVE));
  EXPECT_THAT(enumDir(mountA),
              ::testing::UnorderedElementsAre(L"keep.txt", L"hidden.mohidden",
                                              L"dir.mohidden", L".git"));
  EXPECT_THAT(enumDir(mountB), ::testing::UnorderedElementsAre(L"keep2.txt", L".git"));

  // Phase 2: cross-type skip filters (dir ".git" skipped, file ".git" kept;
  // file "*.mohidden" skipped, dir "dir.mohidden" kept).
  usvfsClearVirtualMappings();
  usvfsAddSkipFileSuffix(L".mohidden");
  usvfsAddSkipDirectory(L".git");
  ASSERT_TRUE(usvfsVirtualLinkDirectoryStatic(modA.c_str(), mountA.c_str(),
                                              LINKFLAG_RECURSIVE));
  ASSERT_TRUE(usvfsVirtualLinkDirectoryStatic(modB.c_str(), mountB.c_str(),
                                              LINKFLAG_RECURSIVE));
  EXPECT_THAT(enumDir(mountA),
              ::testing::UnorderedElementsAre(L"keep.txt", L"dir.mohidden"));
  EXPECT_THAT(enumDir(mountB), ::testing::UnorderedElementsAre(L"keep2.txt", L".git"));

  usvfsClearSkipFileSuffixes();
  usvfsClearSkipDirectories();
}

TEST_F(USVFSTest, PrivateProfileDriveRelativeNonReroutedAndUnicodeFallback)
{
  TempDirGuard temp("usvfs_tvfs_ini");
  CwdGuard cwdGuard;

  const std::filesystem::path realDir  = temp.path / L"real";
  const std::filesystem::path virtDir  = temp.path / L"virt";
  const std::filesystem::path plainIni = temp.path / L"plain.ini";
  std::filesystem::create_directories(realDir);

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  ctx->redirectionTable().addDirectory(
      ush::string_cast<std::string>(virtDir.wstring() + L"\\", ush::CodePage::UTF8),
      usvfs::RedirectionDataLocal(ush::string_cast<std::string>(
          realDir.wstring() + L"\\", ush::CodePage::UTF8)),
      ush::FLAG_CREATETARGET, true);

  // 1. Non-rerouted INI passes through cleanly.
  ASSERT_TRUE(
      usvfs::hook_WritePrivateProfileStringW(L"S", L"K", L"Plain", plainIni.c_str()));
  WCHAR wbuf[128]{};
  ASSERT_GT(usvfs::hook_GetPrivateProfileStringW(L"S", L"K", L"", wbuf,
                                                 static_cast<DWORD>(_countof(wbuf)),
                                                 plainIni.c_str()),
            0u);
  EXPECT_EQ(std::wstring(L"Plain"), std::wstring(wbuf));
  ::WritePrivateProfileStringW(nullptr, nullptr, nullptr, plainIni.c_str());

  // 2. Drive-relative "<tempDrive>:test.ini" resolves via virtualized CWD.
  ASSERT_TRUE(usvfs::hook_SetCurrentDirectoryW(virtDir.c_str()));
  const std::wstring tempDrive(1, temp.path.wstring()[0]);
  const std::wstring driveRelIni = tempDrive + L":test.ini";
  ASSERT_TRUE(usvfs::hook_WritePrivateProfileStringW(L"Sec", L"Key", L"DriveRel",
                                                     driveRelIni.c_str()));
  ASSERT_GT(usvfs::hook_GetPrivateProfileStringW(L"Sec", L"Key", L"", wbuf,
                                                 static_cast<DWORD>(_countof(wbuf)),
                                                 driveRelIni.c_str()),
            0u);
  EXPECT_EQ(std::wstring(L"DriveRel"), std::wstring(wbuf));
  const std::filesystem::path backedDriveRel = realDir / L"test.ini";
  ::WritePrivateProfileStringW(nullptr, nullptr, nullptr, driveRelIni.c_str());
  ::WritePrivateProfileStringW(nullptr, nullptr, nullptr, backedDriveRel.c_str());
  EXPECT_TRUE(std::filesystem::exists(backedDriveRel));

  // 3. ASCII virtual path redirected to a multi-script non-ANSI real leaf:
  //    forces *W fallback in *PrivateProfile*A even on 8.3-enabled volumes!
  const std::filesystem::path uniLeaf = L"\u03A9_\u0416_\u65E5.ini";
  const std::filesystem::path uniVirt = virtDir / L"uni_target.ini";
  const std::filesystem::path uniReal = realDir / uniLeaf;
  const std::string uniVirtA =
      ush::string_cast<std::string>(uniVirt.wstring(), ush::CodePage::LOCAL);

  ctx->redirectionTable().addFile(
      ush::string_cast<std::string>(uniVirt.wstring(), ush::CodePage::UTF8),
      usvfs::RedirectionDataLocal(
          ush::string_cast<std::string>(uniReal.wstring(), ush::CodePage::UTF8)));
  ASSERT_TRUE(
      usvfs::hook_WritePrivateProfileStringA("Main", "Alpha", "One", uniVirtA.c_str()));
  ASSERT_TRUE(
      usvfs::hook_WritePrivateProfileStringA("Main", "Beta", "Two", uniVirtA.c_str()));

  char abuf[256]{};
  const DWORD got = usvfs::hook_GetPrivateProfileStringA(
      "Main", "Alpha", "", abuf, static_cast<DWORD>(sizeof(abuf)), uniVirtA.c_str());
  EXPECT_EQ(3u, got);
  EXPECT_STREQ("One", abuf);

  char secBuf[256];
  std::memset(secBuf, 0xCC, sizeof(secBuf));
  const DWORD secLen = usvfs::hook_GetPrivateProfileSectionA(
      "Main", secBuf, static_cast<DWORD>(sizeof(secBuf)), uniVirtA.c_str());
  ASSERT_GT(secLen, 1u);
  ASSERT_LT(secLen, sizeof(secBuf));
  // GetPrivateProfileSectionA returns the char count excluding the final NUL,
  // so the double-NUL terminator sits at secBuf[secLen - 1] and secBuf[secLen].
  EXPECT_EQ('\0', secBuf[secLen - 1]);
  EXPECT_EQ('\0', secBuf[secLen]);
  std::vector<std::string> entries;
  for (size_t pos = 0; pos < secLen;) {
    const std::string item(secBuf + pos);
    entries.push_back(item);
    pos += item.size() + 1;
  }
  EXPECT_THAT(entries, ::testing::UnorderedElementsAre("Alpha=One", "Beta=Two"));

  // Hooked INI cache flush on a non-existent virtual subdir must not create fake dirs.
  const std::filesystem::path flushMissing = temp.path / L"no_fake_dir" / L"flush.ini";
  usvfs::hook_WritePrivateProfileStringW(nullptr, nullptr, nullptr,
                                         flushMissing.c_str());
  EXPECT_FALSE(std::filesystem::exists(flushMissing.parent_path()));

  // Flush Windows INI cache before TempDirGuard deletes temp dir.
  ::WritePrivateProfileStringW(nullptr, nullptr, nullptr, uniVirt.c_str());
  ::WritePrivateProfileStringW(nullptr, nullptr, nullptr, uniReal.c_str());
  ::WritePrivateProfileStringA(nullptr, nullptr, nullptr, uniVirtA.c_str());
  EXPECT_TRUE(std::filesystem::exists(uniReal));
}

TEST_F(USVFSTest, SetFileApisToOEMRespectsCodePageInGetCurrentDirectoryA)
{
  TempDirGuard temp("usvfs_tvfs_oem");
  CwdGuard cwdGuard;
  FileApisAnsiGuard apisGuard;

  const std::filesystem::path oemDir = temp.path / L"caf\u00E9";
  std::filesystem::create_directories(oemDir);
  ASSERT_TRUE(::SetCurrentDirectoryW(oemDir.c_str()));

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));

  ::SetFileApisToOEM();
  EXPECT_FALSE(::AreFileApisANSI());
  const UINT expectedCp   = ::AreFileApisANSI() ? CP_ACP : CP_OEMCP;
  const std::wstring wCwd = winapi::wide::getCurrentDirectory();
  const int need = ::WideCharToMultiByte(expectedCp, 0, wCwd.c_str(), -1, nullptr, 0,
                                         nullptr, nullptr);
  ASSERT_GT(need, 0);
  std::string expected(static_cast<size_t>(need), '\0');
  ASSERT_GT(::WideCharToMultiByte(expectedCp, 0, wCwd.c_str(), -1, expected.data(),
                                  need, nullptr, nullptr),
            0);
  expected.resize(static_cast<size_t>(need - 1));

  char actualBuf[MAX_PATH * 2]{};
  const DWORD actualLen = usvfs::hook_GetCurrentDirectoryA(
      static_cast<DWORD>(sizeof(actualBuf)), actualBuf);
  ASSERT_GT(actualLen, 0u);
  EXPECT_EQ(expected, std::string(actualBuf, actualLen));
  EXPECT_EQ(expected, ush::string_cast<std::string>(wCwd, ush::CodePage::LOCAL));
}

TEST_F(USVFSTest, MoveFileExWAndCopyFileExWVirtualMutations)
{
  TempDirGuard temp("usvfs_tvfs_mut");
  const std::filesystem::path srcReal  = temp.path / L"src.txt";
  const std::filesystem::path dstReal  = temp.path / L"dst.txt";
  const std::filesystem::path srcVirt  = temp.path / L"v_src.txt";
  const std::filesystem::path dstVirt  = temp.path / L"v_dst.txt";
  const std::filesystem::path copyVirt = temp.path / L"v_copy.txt";
  writeTextFile(srcReal, "source-data");
  writeTextFile(dstReal, "dest-data");

  auto params = defaultUsvfsParams();
  std::unique_ptr<usvfs::HookContext> ctx(
      usvfsCreateHookContext(*params, ::GetModuleHandle(nullptr)));
  ctx->redirectionTable().addFile(
      ush::string_cast<std::string>(srcVirt.wstring(), ush::CodePage::UTF8),
      usvfs::RedirectionDataLocal(
          ush::string_cast<std::string>(srcReal.wstring(), ush::CodePage::UTF8)));
  ctx->redirectionTable().addFile(
      ush::string_cast<std::string>(dstVirt.wstring(), ush::CodePage::UTF8),
      usvfs::RedirectionDataLocal(
          ush::string_cast<std::string>(dstReal.wstring(), ush::CodePage::UTF8)));

  // CopyFileExW: fail when target exists with COPY_FILE_FAIL_IF_EXISTS, then overwrite.
  ::SetLastError(ERROR_SUCCESS);
  EXPECT_FALSE(usvfs::hook_CopyFileExW(srcVirt.c_str(), dstVirt.c_str(), nullptr,
                                       nullptr, nullptr, COPY_FILE_FAIL_IF_EXISTS));
  EXPECT_EQ(ERROR_FILE_EXISTS, ::GetLastError());

  ::SetLastError(ERROR_SUCCESS);
  ASSERT_TRUE(usvfs::hook_CopyFileExW(srcVirt.c_str(), dstVirt.c_str(), nullptr,
                                      nullptr, nullptr, 0));
  EXPECT_EQ(ERROR_SUCCESS, ::GetLastError());

  ASSERT_TRUE(usvfs::hook_CopyFileExW(srcVirt.c_str(), copyVirt.c_str(), nullptr,
                                      nullptr, nullptr, COPY_FILE_FAIL_IF_EXISTS));
  EXPECT_TRUE(std::filesystem::exists(copyVirt));

  // MoveFileExW: collision without MOVEFILE_REPLACE_EXISTING, then overwrite.
  ::SetLastError(ERROR_SUCCESS);
  EXPECT_FALSE(usvfs::hook_MoveFileExW(srcVirt.c_str(), dstVirt.c_str(), 0));
  EXPECT_NE(ERROR_SUCCESS, ::GetLastError());

  ::SetLastError(ERROR_SUCCESS);
  ASSERT_TRUE(usvfs::hook_MoveFileExW(srcVirt.c_str(), dstVirt.c_str(),
                                      MOVEFILE_REPLACE_EXISTING));
  EXPECT_EQ(ERROR_SUCCESS, ::GetLastError());
  EXPECT_FALSE(std::filesystem::exists(srcReal));
  std::ifstream dstIn(dstReal, std::ios::binary);
  const std::string movedContent((std::istreambuf_iterator<char>(dstIn)),
                                 std::istreambuf_iterator<char>());
  EXPECT_EQ("source-data", movedContent);
}

TEST_F(USVFSTestAuto, VirtualLinkerFailIfExistsAndMultiModPriority)
{
  TempDirGuard temp("usvfs_tvfs_prio");
  const std::filesystem::path mod1  = temp.path / L"mod1";
  const std::filesystem::path mod2  = temp.path / L"mod2";
  const std::filesystem::path mount = temp.path / L"mount";
  writeTextFile(mod1 / L"shared.txt", "from-mod1");
  writeTextFile(mod2 / L"shared.txt", "from-mod2-override");
  std::filesystem::create_directories(mount);

  auto readVirtualFile = [](const std::filesystem::path& p) {
    HANDLE h =
        hooked_NtOpenFile(p.c_str(), FILE_GENERIC_READ | SYNCHRONIZE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (h == INVALID_HANDLE_VALUE) {
      return std::string();
    }
    std::string data = readHandleBytes(h);
    usvfs::hook_NtClose(h);
    return data;
  };

  // Default priority: mod2 overrides mod1.
  ASSERT_TRUE(
      usvfsVirtualLinkDirectoryStatic(mod1.c_str(), mount.c_str(), LINKFLAG_RECURSIVE));
  ASSERT_TRUE(
      usvfsVirtualLinkDirectoryStatic(mod2.c_str(), mount.c_str(), LINKFLAG_RECURSIVE));
  EXPECT_EQ("from-mod2-override", readVirtualFile(mount / L"shared.txt"));

  // LINKFLAG_FAILIFEXISTS on an existing directory fails with ERROR_FILE_EXISTS,
  // and on an existing virtual file preserves mod1's entry.
  usvfsClearVirtualMappings();
  ASSERT_TRUE(
      usvfsVirtualLinkDirectoryStatic(mod1.c_str(), mount.c_str(), LINKFLAG_RECURSIVE));
  ::SetLastError(ERROR_SUCCESS);
  EXPECT_FALSE(usvfsVirtualLinkDirectoryStatic(
      mod2.c_str(), mount.c_str(), LINKFLAG_RECURSIVE | LINKFLAG_FAILIFEXISTS));
  EXPECT_EQ(ERROR_FILE_EXISTS, ::GetLastError());

  ::SetLastError(ERROR_SUCCESS);
  EXPECT_FALSE(usvfsVirtualLinkFile((mod2 / L"shared.txt").c_str(),
                                    (mount / L"shared.txt").c_str(),
                                    LINKFLAG_FAILIFEXISTS));
  EXPECT_EQ(ERROR_FILE_EXISTS, ::GetLastError());
  EXPECT_EQ("from-mod1", readVirtualFile(mount / L"shared.txt"));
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
