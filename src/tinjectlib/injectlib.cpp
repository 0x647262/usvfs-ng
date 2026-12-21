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
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <vector>

#include <boost/filesystem.hpp>
#include <boost/predef.h>
namespace fs = boost::filesystem;

#include "injectlib.h"
#include <addrtools.h>
#include <exceptionex.h>
#include <spdlog/spdlog.h>
#include <stringcast.h>
#include <stringutils.h>

using namespace usvfs::shared;

#if !BOOST_ARCH_X86_64 && !BOOST_ARCH_X86_32
#error "unsupported architecture"
#endif

namespace
{

constexpr size_t kMaxFunctionName = 64;
constexpr size_t kDataOffset      = 0x180;

size_t alignUp(size_t value, size_t alignment) noexcept
{
  const size_t mask = alignment - 1;
  return (value + mask) & ~mask;
}

DWORD getPageSize() noexcept
{
  SYSTEM_INFO sysInfo{};
  ::GetSystemInfo(&sysInfo);
  return sysInfo.dwPageSize ? sysInfo.dwPageSize : 0x1000;
}

struct InjectStubData64
{
  uint64_t returnAddress;
  uint64_t loadLibraryW;
  uint64_t getProcAddress;
  uint64_t dllPath;
  uint64_t initFunction;
  uint64_t userData;
  uint64_t userDataSize;
};

struct ByteEmitter
{
  void u8(uint8_t v) { code.push_back(v); }

  void u32(uint32_t v)
  {
    const auto* p = reinterpret_cast<const uint8_t*>(&v);
    code.insert(code.end(), p, p + 4);
  }

  void i32(int32_t v) { u32(static_cast<uint32_t>(v)); }

  size_t pos() const noexcept { return code.size(); }

  void patchI8(size_t offset, int8_t v) { code[offset] = static_cast<uint8_t>(v); }

  void patchI32(size_t offset, int32_t v)
  {
    const auto* p = reinterpret_cast<const uint8_t*>(&v);
    std::memcpy(code.data() + offset, p, 4);
  }

  size_t emitJzRel8Placeholder()
  {
    u8(0x74);
    const size_t relPos = code.size();
    u8(0x00);
    return relPos;
  }

  void patchJzRel8(size_t relPos, size_t targetPos)
  {
    const ptrdiff_t diff =
        static_cast<ptrdiff_t>(targetPos) - static_cast<ptrdiff_t>(relPos + 1);
    if (diff < -128 || diff > 127) {
      throw std::logic_error("injection stub relative branch out of int8 range");
    }
    patchI8(relPos, static_cast<int8_t>(diff));
  }

  void emitRipDisp32(size_t targetOffset)
  {
    const size_t dispPos = code.size();
    i32(0);
    ripFixups.push_back({dispPos, code.size(), targetOffset});
  }

  void resolveRipFixups()
  {
    for (const auto& f : ripFixups) {
      const ptrdiff_t disp =
          static_cast<ptrdiff_t>(f.targetOffset) - static_cast<ptrdiff_t>(f.nextInsn);
      if (disp < std::numeric_limits<int32_t>::min() ||
          disp > std::numeric_limits<int32_t>::max()) {
        throw std::logic_error("injection stub RIP displacement out of int32 range");
      }
      patchI32(f.dispPos, static_cast<int32_t>(disp));
    }
  }

  struct RipFixup
  {
    size_t dispPos;
    size_t nextInsn;
    size_t targetOffset;
  };

  std::vector<uint8_t> code;
  std::vector<RipFixup> ripFixups;
};

#if BOOST_ARCH_X86_64
// Builds a position-independent, Win11 CET-safe x64 stub at offset 0 referencing
// InjectStubData64 at offset `kDataOffset` via RIP-relative addressing.
// Saves/restores rflags, all 15 GPRs, and volatile XMM0-XMM5.
// When `hasReturnAddress` is true (suspended thread hijack), exits via
// `jmp qword ptr [rip + disp32]` (no `ret` / shadow-stack mismatch).
// When false (CreateRemoteThread entry), returns 0 via `xor eax, eax; ret`.
std::vector<uint8_t> buildStubX64(bool hasReturnAddress, bool hasInit, bool skipInit)
{
  ByteEmitter e;

  // pushfq + cld + push rax..r15 (no pushed return-address slot — CET-safe).
  e.u8(0x9C);  // pushfq
  e.u8(0xFC);  // cld (clear direction flag for hijacked threads)
  e.u8(0x50);  // push rax
  e.u8(0x51);  // push rcx
  e.u8(0x52);  // push rdx
  e.u8(0x53);  // push rbx
  e.u8(0x55);  // push rbp
  e.u8(0x56);  // push rsi
  e.u8(0x57);  // push rdi
  e.u8(0x41);
  e.u8(0x50);  // push r8
  e.u8(0x41);
  e.u8(0x51);  // push r9
  e.u8(0x41);
  e.u8(0x52);  // push r10
  e.u8(0x41);
  e.u8(0x53);  // push r11
  e.u8(0x41);
  e.u8(0x54);  // push r12
  e.u8(0x41);
  e.u8(0x55);  // push r13
  e.u8(0x41);
  e.u8(0x56);  // push r14
  e.u8(0x41);
  e.u8(0x57);  // push r15

  // Align rsp to 16 bytes for the Windows x64 ABI and reserve:
  //   [rsp + 0x00 .. rsp + 0x1F]: 32-byte shadow space
  //   [rsp + 0x20 .. rsp + 0x7F]: 96-byte save area for volatile XMM0-XMM5
  // rbp is already saved above and is non-volatile across WinAPI/init calls.
  e.u8(0x48);
  e.u8(0x89);
  e.u8(0xE5);  // mov rbp, rsp
  e.u8(0x48);
  e.u8(0x83);
  e.u8(0xE4);
  e.u8(0xF0);  // and rsp, -16
  e.u8(0x48);
  e.u8(0x81);
  e.u8(0xEC);
  e.u32(0x80);  // sub rsp, 0x80

  // Save XMM0-XMM5: movdqu [rsp + 0x20 + 16*i], xmmi (F3 0F 7F /r)
  for (uint8_t i = 0; i < 6; ++i) {
    e.u8(0xF3);
    e.u8(0x0F);
    e.u8(0x7F);
    e.u8(static_cast<uint8_t>(0x44 | (i << 3)));
    e.u8(0x24);
    e.u8(static_cast<uint8_t>(0x20 + i * 0x10));
  }

  // mov rcx, [rip + data.dllPath]
  e.u8(0x48);
  e.u8(0x8B);
  e.u8(0x0D);
  e.emitRipDisp32(kDataOffset + offsetof(InjectStubData64, dllPath));
  // call [rip + data.loadLibraryW]
  e.u8(0xFF);
  e.u8(0x15);
  e.emitRipDisp32(kDataOffset + offsetof(InjectStubData64, loadLibraryW));

  // test rax, rax; jz done
  e.u8(0x48);
  e.u8(0x85);
  e.u8(0xC0);
  const size_t jzLoadFailed = e.emitJzRel8Placeholder();

  size_t jzNoInitName = 0;
  size_t jzSkipInit   = 0;
  if (hasInit) {
    // mov rdx, [rip + data.initFunction]
    e.u8(0x48);
    e.u8(0x8B);
    e.u8(0x15);
    e.emitRipDisp32(kDataOffset + offsetof(InjectStubData64, initFunction));
    // test rdx, rdx; jz done
    e.u8(0x48);
    e.u8(0x85);
    e.u8(0xD2);
    jzNoInitName = e.emitJzRel8Placeholder();

    // mov rcx, rax (HMODULE)
    e.u8(0x48);
    e.u8(0x89);
    e.u8(0xC1);
    // call [rip + data.getProcAddress]
    e.u8(0xFF);
    e.u8(0x15);
    e.emitRipDisp32(kDataOffset + offsetof(InjectStubData64, getProcAddress));

    // test rax, rax
    e.u8(0x48);
    e.u8(0x85);
    e.u8(0xC0);
    if (skipInit) {
      jzSkipInit = e.emitJzRel8Placeholder();
    } else {
      // jnz +1; int3 (break cleanly for debugger if required init export is missing)
      e.u8(0x75);
      e.u8(0x01);
      e.u8(0xCC);
    }

    // mov rcx, [rip + data.userData]
    e.u8(0x48);
    e.u8(0x8B);
    e.u8(0x0D);
    e.emitRipDisp32(kDataOffset + offsetof(InjectStubData64, userData));
    // mov rdx, [rip + data.userDataSize]
    e.u8(0x48);
    e.u8(0x8B);
    e.u8(0x15);
    e.emitRipDisp32(kDataOffset + offsetof(InjectStubData64, userDataSize));
    // call rax
    e.u8(0xFF);
    e.u8(0xD0);
  }

  const size_t donePos = e.pos();
  e.patchJzRel8(jzLoadFailed, donePos);
  if (hasInit) {
    e.patchJzRel8(jzNoInitName, donePos);
    if (skipInit) {
      e.patchJzRel8(jzSkipInit, donePos);
    }
  }

  // Restore XMM0-XMM5: movdqu xmmi, [rsp + 0x20 + 16*i] (F3 0F 6F /r)
  for (uint8_t i = 0; i < 6; ++i) {
    e.u8(0xF3);
    e.u8(0x0F);
    e.u8(0x6F);
    e.u8(static_cast<uint8_t>(0x44 | (i << 3)));
    e.u8(0x24);
    e.u8(static_cast<uint8_t>(0x20 + i * 0x10));
  }

  // mov rsp, rbp
  e.u8(0x48);
  e.u8(0x89);
  e.u8(0xEC);

  // Restore r15..rax + rflags in exact reverse order.
  e.u8(0x41);
  e.u8(0x5F);  // pop r15
  e.u8(0x41);
  e.u8(0x5E);  // pop r14
  e.u8(0x41);
  e.u8(0x5D);  // pop r13
  e.u8(0x41);
  e.u8(0x5C);  // pop r12
  e.u8(0x41);
  e.u8(0x5B);  // pop r11
  e.u8(0x41);
  e.u8(0x5A);  // pop r10
  e.u8(0x41);
  e.u8(0x59);  // pop r9
  e.u8(0x41);
  e.u8(0x58);  // pop r8
  e.u8(0x5F);  // pop rdi
  e.u8(0x5E);  // pop rsi
  e.u8(0x5D);  // pop rbp
  e.u8(0x5B);  // pop rbx
  e.u8(0x5A);  // pop rdx
  e.u8(0x59);  // pop rcx
  e.u8(0x58);  // pop rax
  e.u8(0x9D);  // popfq

  if (hasReturnAddress) {
    // CET-safe indirect jump directly to original RIP — zero GPRs clobbered, no ret.
    e.u8(0xFF);
    e.u8(0x25);
    e.emitRipDisp32(kDataOffset + offsetof(InjectStubData64, returnAddress));
  } else {
    // CreateRemoteThread entry point: return 0 cleanly via normal ret.
    e.u8(0x31);
    e.u8(0xC0);  // xor eax, eax
    e.u8(0xC3);  // ret
  }

  if (e.code.size() > kDataOffset) {
    throw std::logic_error("x64 injection stub exceeded reserved code offset");
  }
  e.resolveRipFixups();
  return e.code;
}
#else
// Builds a CET-safe x86 stub at offset 0. When `returnAddress != 0`, exits via
// `jmp dword ptr [remoteRetAddrSlot]` (no pushed return slot / shadow-stack mismatch).
// When `returnAddress == 0` (CreateRemoteThread entry), returns 0 via `xor eax, eax;
// ret 4`.
std::vector<uint8_t> buildStubX86(uint32_t returnAddress, uint32_t remoteRetAddrSlot,
                                  uint32_t loadLibraryW, uint32_t getProcAddress,
                                  uint32_t remoteDllPath, uint32_t remoteInitFunc,
                                  uint32_t remoteUserData, uint32_t userDataSize,
                                  bool skipInit)
{
  ByteEmitter e;

  e.u8(0x60);  // pushad
  e.u8(0x9C);  // pushfd
  e.u8(0xFC);  // cld (clear direction flag for hijacked threads)

  // LoadLibraryW(remoteDllPath) — __stdcall
  e.u8(0x68);
  e.u32(remoteDllPath);
  e.u8(0xB8);
  e.u32(loadLibraryW);
  e.u8(0xFF);
  e.u8(0xD0);  // call eax

  // test eax, eax; jz done
  e.u8(0x85);
  e.u8(0xC0);
  const size_t jzLoadFailed = e.emitJzRel8Placeholder();

  size_t jzSkipInit = 0;
  if (remoteInitFunc != 0) {
    // GetProcAddress(hModule, remoteInitFunc) — __stdcall
    e.u8(0x68);
    e.u32(remoteInitFunc);
    e.u8(0x50);  // push eax
    e.u8(0xB8);
    e.u32(getProcAddress);
    e.u8(0xFF);
    e.u8(0xD0);  // call eax

    // test eax, eax
    e.u8(0x85);
    e.u8(0xC0);
    if (skipInit) {
      jzSkipInit = e.emitJzRel8Placeholder();
    } else {
      // jnz +1; int3 (break cleanly for debugger if required init export is missing)
      e.u8(0x75);
      e.u8(0x01);
      e.u8(0xCC);
    }

    // initFunction(remoteUserData, userDataSize) — __cdecl
    e.u8(0x68);
    e.u32(userDataSize);
    e.u8(0x68);
    e.u32(remoteUserData);
    e.u8(0xFF);
    e.u8(0xD0);  // call eax
    e.u8(0x83);
    e.u8(0xC4);
    e.u8(0x08);  // add esp, 8
  }

  const size_t donePos = e.pos();
  e.patchJzRel8(jzLoadFailed, donePos);
  if (remoteInitFunc != 0 && skipInit) {
    e.patchJzRel8(jzSkipInit, donePos);
  }

  e.u8(0x9D);  // popfd
  e.u8(0x61);  // popad

  if (returnAddress != 0) {
    // CET-safe indirect jump directly to original EIP — no regs clobbered, no ret.
    e.u8(0xFF);
    e.u8(0x25);
    e.u32(remoteRetAddrSlot);  // jmp dword ptr [remoteRetAddrSlot]
  } else {
    // CreateRemoteThread entry point (__stdcall DWORD ThreadProc(LPVOID)).
    e.u8(0x31);
    e.u8(0xC0);  // xor eax, eax
    e.u8(0xC2);
    e.u8(0x04);
    e.u8(0x00);  // ret 4
  }

  if (e.code.size() > kDataOffset) {
    throw std::logic_error("x86 injection stub exceeded reserved code offset");
  }
  return e.code;
}
#endif

REGWORD WriteInjectionStub(HANDLE processHandle, LPCWSTR dllName, LPCSTR initFunction,
                           LPCVOID userData, size_t userDataSize, bool skipInit,
                           REGWORD returnAddress)
{
  HMODULE k32mod = ::GetModuleHandleW(L"kernel32.dll");
  if (k32mod == nullptr) {
    k32mod = ::LoadLibraryW(L"kernel32.dll");
  }
  if (k32mod == nullptr) {
    throw windows_error("kernel32.dll not loaded?");
  }

  const auto loadLibraryAddr =
      reinterpret_cast<uintptr_t>(::GetProcAddress(k32mod, "LoadLibraryW"));
  const auto getProcAddressAddr =
      reinterpret_cast<uintptr_t>(::GetProcAddress(k32mod, "GetProcAddress"));
  if (loadLibraryAddr == 0 || getProcAddressAddr == 0) {
    throw windows_error("failed to determine address for required functions");
  }

  constexpr size_t kMaxDllPathChars = 32767;
  const size_t dllChars             = wcsnlen_s(dllName, kMaxDllPathChars);
  if (dllChars == 0 || dllChars >= kMaxDllPathChars) {
    throw std::invalid_argument("invalid dll path length for injection");
  }
  const size_t dllBytes = (dllChars + 1) * sizeof(WCHAR);

  size_t initBytes = 0;
  char initBuf[kMaxFunctionName + 1]{};
  if (initFunction != nullptr && initFunction[0] != '\0') {
    strncpy_s(initBuf, kMaxFunctionName + 1, initFunction, kMaxFunctionName);
    initBytes = std::strlen(initBuf) + 1;
  }

  const bool hasUserData       = (userData != nullptr && userDataSize > 0);
  const size_t actualUserBytes = hasUserData ? userDataSize : 0;

  // Layout inside code/RO page(s) (allocated RW, then flipped to PAGE_EXECUTE_READ):
  //   [0x000 .. kDataOffset)             : stub machine code
  //   [kDataOffset .. dllPathOffset)     : InjectStubData64 (x64) / uint32_t retAddr
  //   (x86) [dllPathOffset .. initFuncOffset)  : NUL-terminated UTF-16 DLL path
  //   [initFuncOffset .. roEnd)          : NUL-terminated ANSI init function name
  // Optional writable page(s) (kept PAGE_READWRITE, non-executable):
  //   [codeRegionSize .. totalSize)      : mutable copy of userData (if any)
  const size_t pageSize = getPageSize();
#if BOOST_ARCH_X86_64
  const size_t dllPathOffset = kDataOffset + sizeof(InjectStubData64);
#else
  const size_t dllPathOffset = kDataOffset + sizeof(uint32_t);
#endif
  const size_t initFuncOffset = alignUp(dllPathOffset + dllBytes, alignof(char));
  const size_t roEnd          = initFuncOffset + initBytes;
  const size_t codeRegionSize = alignUp(roEnd, pageSize);
  const size_t userDataOffset = codeRegionSize;
  const size_t totalSize = hasUserData
                               ? alignUp(codeRegionSize + actualUserBytes, pageSize)
                               : codeRegionSize;

  PBYTE remoteBase = reinterpret_cast<PBYTE>(::VirtualAllocEx(
      processHandle, nullptr, totalSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  if (remoteBase == nullptr) {
    throw windows_error("failed to allocate memory in target process");
  }

  std::vector<uint8_t> roPage(codeRegionSize, 0);

  const uintptr_t remoteBaseAddr = reinterpret_cast<uintptr_t>(remoteBase);
  const uintptr_t remoteDllPath  = remoteBaseAddr + dllPathOffset;
  const uintptr_t remoteInitFunc =
      (initBytes > 0) ? (remoteBaseAddr + initFuncOffset) : 0;
  const uintptr_t remoteUserData = hasUserData ? (remoteBaseAddr + userDataOffset) : 0;

  std::memcpy(roPage.data() + dllPathOffset, dllName, dllChars * sizeof(WCHAR));
  if (initBytes > 0) {
    std::memcpy(roPage.data() + initFuncOffset, initBuf, initBytes);
  }

#if BOOST_ARCH_X86_64
  InjectStubData64 data{};
  data.returnAddress  = static_cast<uint64_t>(returnAddress);
  data.loadLibraryW   = static_cast<uint64_t>(loadLibraryAddr);
  data.getProcAddress = static_cast<uint64_t>(getProcAddressAddr);
  data.dllPath        = static_cast<uint64_t>(remoteDllPath);
  data.initFunction   = static_cast<uint64_t>(remoteInitFunc);
  data.userData       = static_cast<uint64_t>(remoteUserData);
  data.userDataSize   = static_cast<uint64_t>(actualUserBytes);
  std::memcpy(roPage.data() + kDataOffset, &data, sizeof(data));

  const std::vector<uint8_t> stub =
      buildStubX64(returnAddress != 0, initBytes > 0, skipInit);
#else
  const uint32_t retAddr32 = static_cast<uint32_t>(returnAddress);
  std::memcpy(roPage.data() + kDataOffset, &retAddr32, sizeof(retAddr32));
  const uint32_t remoteRetAddrSlot =
      static_cast<uint32_t>(remoteBaseAddr + kDataOffset);

  const std::vector<uint8_t> stub = buildStubX86(
      retAddr32, remoteRetAddrSlot, static_cast<uint32_t>(loadLibraryAddr),
      static_cast<uint32_t>(getProcAddressAddr), static_cast<uint32_t>(remoteDllPath),
      static_cast<uint32_t>(remoteInitFunc), static_cast<uint32_t>(remoteUserData),
      static_cast<uint32_t>(actualUserBytes), skipInit);
#endif

  assert(stub.size() <= kDataOffset);
  std::memcpy(roPage.data(), stub.data(), stub.size());

  SIZE_T written = 0;
  if (!::WriteProcessMemory(processHandle, remoteBase, roPage.data(), roPage.size(),
                            &written) ||
      written != roPage.size()) {
    ::VirtualFreeEx(processHandle, remoteBase, 0, MEM_RELEASE);
    throw windows_error("failed to write stub to target process");
  }

  if (hasUserData) {
    written = 0;
    if (!::WriteProcessMemory(processHandle, remoteBase + userDataOffset, userData,
                              actualUserBytes, &written) ||
        written != actualUserBytes) {
      ::VirtualFreeEx(processHandle, remoteBase, 0, MEM_RELEASE);
      throw windows_error("failed to write user data to target process");
    }
  }

  // W^X: transition ONLY the code/RO page(s) to PAGE_EXECUTE_READ; userData stays RW.
  DWORD oldProtect = 0;
  if (!::VirtualProtectEx(processHandle, remoteBase, codeRegionSize, PAGE_EXECUTE_READ,
                          &oldProtect)) {
    ::VirtualFreeEx(processHandle, remoteBase, 0, MEM_RELEASE);
    throw windows_error("failed to protect stub memory as execute-read");
  }

  ::FlushInstructionCache(processHandle, remoteBase, stub.size());

  return reinterpret_cast<REGWORD>(remoteBase);
}

void InjectDLLEIP(HANDLE processHandle, HANDLE threadHandle, LPCWSTR dllName,
                  LPCSTR initFunction, LPCVOID userData, size_t userDataSize,
                  bool skipInit)
{
  HANDLE openedThread =
      ::OpenThread((THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME),
                   FALSE, ::GetThreadId(threadHandle));

  if (openedThread == nullptr) {
    throw windows_error("failed to open thread");
  }
  ON_BLOCK_EXIT([openedThread]() {
    ::CloseHandle(openedThread);
  });

  alignas(16) CONTEXT threadContext = {};
  threadContext.ContextFlags        = CONTEXT_CONTROL;

  if (::GetThreadContext(openedThread, &threadContext) == 0) {
    throw windows_error("failed to access thread context.");
  }

#if BOOST_ARCH_X86_64
  const REGWORD returnAddress = threadContext.Rip;
#else
  const REGWORD returnAddress = threadContext.Eip;
#endif

  const REGWORD stubAddress =
      WriteInjectionStub(processHandle, dllName, initFunction, userData, userDataSize,
                         skipInit, returnAddress);

#if BOOST_ARCH_X86_64
  threadContext.Rip = stubAddress;
#else
  threadContext.Eip = stubAddress;
#endif

  if (::SetThreadContext(openedThread, &threadContext) == 0) {
    ::VirtualFreeEx(processHandle, reinterpret_cast<LPVOID>(stubAddress), 0,
                    MEM_RELEASE);
    throw windows_error("failed to overwrite thread context");
  }
}

}  // namespace

void InjectLib::InjectDLL(HANDLE processHandle, HANDLE threadHandle, LPCWSTR dllName,
                          LPCSTR initFunction, LPCVOID userData, size_t userDataSize,
                          bool skipInit)
{
  namespace bfs = boost::filesystem;
  if (!exists(bfs::path(dllName))) {
    USVFS_THROW_EXCEPTION(file_not_found_error()
                          << ex_msg(string_cast<std::string>(dllName)));
  }
  if (threadHandle == INVALID_HANDLE_VALUE) {
    // Live attach: use CreateRemoteThread to avoid hijacking a thread holding
    // loader/heap locks (and remain CET-safe with a normal return address).
    const DWORD pid = ::GetProcessId(processHandle);
    spdlog::get("usvfs")->info(
        "inject dll to running process {0} via CreateRemoteThread", pid);

    const REGWORD stubAddress = WriteInjectionStub(processHandle, dllName, initFunction,
                                                   userData, userDataSize, skipInit, 0);
    DWORD remoteTid           = 0;
    HANDLE remoteThread       = ::CreateRemoteThread(
        processHandle, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(stubAddress), nullptr, 0, &remoteTid);
    if (remoteThread == nullptr) {
      ::VirtualFreeEx(processHandle, reinterpret_cast<LPVOID>(stubAddress), 0,
                      MEM_RELEASE);
      throw windows_error("failed to create remote thread for injection");
    }
    ON_BLOCK_EXIT([remoteThread]() {
      ::CloseHandle(remoteThread);
    });

    const DWORD waitRes = ::WaitForSingleObject(remoteThread, 10000);
    if (waitRes == WAIT_TIMEOUT) {
      USVFS_THROW_EXCEPTION(timeout_error()
                            << ex_msg("remote injection thread timed out"));
    }
    if (waitRes == WAIT_FAILED) {
      throw windows_error("failed while waiting for remote injection thread");
    }

    DWORD exitCode = 0;
    if (::GetExitCodeThread(remoteThread, &exitCode) && exitCode != 0) {
      spdlog::get("usvfs")->warn("remote injection thread {0} exited with code {1}",
                                 remoteTid, exitCode);
    }
    // Safe to reclaim remote stub allocation once the remote thread has exited.
    ::VirtualFreeEx(processHandle, reinterpret_cast<LPVOID>(stubAddress), 0,
                    MEM_RELEASE);
  } else {
    InjectDLLEIP(processHandle, threadHandle, dllName, initFunction, userData,
                 userDataSize, skipInit);
  }
}
