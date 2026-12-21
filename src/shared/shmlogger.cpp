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
#pragma warning(disable : 4714)
#pragma warning(disable : 4503)
#pragma warning(push, 3)
#include "shmlogger.h"
#include <boost/interprocess/detail/shared_dir_helpers.hpp>
#pragma warning(pop)

#include <algorithm>
#include <comdef.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <format>
#include <shlobj.h>
#include <string_view>

#include <boost/filesystem.hpp>
#include <boost/interprocess/detail/os_file_functions.hpp>

#include "logfmt.h"
#include "stringcast.h"

#pragma warning(disable : 4996)

namespace
{

constexpr uint32_t kShmLogMagic   = 0x5553564Cu;  // 'USVL'
constexpr uint32_t kShmLogVersion = 1u;
constexpr DWORD kMutexTimeoutMs   = 50u;
constexpr DWORD kWaitSliceMs      = 100u;

std::wstring buildKernelName(std::wstring_view prefix, const std::string& suffix)
{
  std::wstring out(prefix);
  out.append(usvfs::shared::string_cast<std::wstring>(suffix));
  return out;
}

unsigned char toLowerAscii(unsigned char ch) noexcept
{
  return (ch >= 'A' && ch <= 'Z') ? static_cast<unsigned char>(ch + ('a' - 'A')) : ch;
}

void replaceAsciiCaseInsensitive(std::string& target, std::string_view needle,
                                 std::string_view replacement)
{
  if (needle.empty() || target.size() < needle.size()) {
    return;
  }

  size_t pos = 0;
  while (pos + needle.size() <= target.size()) {
    bool match = true;
    for (size_t i = 0; i < needle.size(); ++i) {
      if (toLowerAscii(static_cast<unsigned char>(target[pos + i])) !=
          toLowerAscii(static_cast<unsigned char>(needle[i]))) {
        match = false;
        break;
      }
    }
    if (match) {
      target.replace(pos, needle.size(), replacement);
      pos += replacement.size();
    } else {
      ++pos;
    }
  }
}

}  // namespace

namespace usvfs::detail
{

ShmLogChannel::~ShmLogChannel()
{
  close();
}

void ShmLogChannel::close() noexcept
{
  if (m_Ring != nullptr) {
    ::UnmapViewOfFile(m_Ring);
    m_Ring = nullptr;
  }
  if (m_Semaphore != nullptr) {
    ::CloseHandle(m_Semaphore);
    m_Semaphore = nullptr;
  }
  if (m_Mutex != nullptr) {
    ::CloseHandle(m_Mutex);
    m_Mutex = nullptr;
  }
  if (m_Mapping != nullptr) {
    ::CloseHandle(m_Mapping);
    m_Mapping = nullptr;
  }
  m_IsOwner = false;
}

void ShmLogChannel::create(const std::string& name)
{
  close();

  const std::wstring shmName   = buildKernelName(L"Local\\usvfs_log_shm_", name);
  const std::wstring mutexName = buildKernelName(L"Local\\usvfs_log_mutex_", name);
  const std::wstring semName   = buildKernelName(L"Local\\usvfs_log_sem_", name);

  m_Mapping = ::CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                                   static_cast<DWORD>(sizeof(ShmLogRingBuffer)),
                                   shmName.c_str());
  if (m_Mapping == nullptr) {
    throw std::runtime_error("failed to create shm log file mapping");
  }

  m_Ring = static_cast<ShmLogRingBuffer*>(::MapViewOfFile(
      m_Mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(ShmLogRingBuffer)));
  if (m_Ring == nullptr) {
    close();
    throw std::runtime_error("failed to map shm log ring buffer");
  }

  m_Mutex = ::CreateMutexW(nullptr, FALSE, mutexName.c_str());
  if (m_Mutex == nullptr) {
    close();
    throw std::runtime_error("failed to create shm log mutex");
  }

  m_Semaphore = ::CreateSemaphoreW(
      nullptr, 0, static_cast<LONG>(ShmLogRingBuffer::kCapacity), semName.c_str());
  if (m_Semaphore == nullptr) {
    close();
    throw std::runtime_error("failed to create shm log semaphore");
  }

  m_IsOwner = true;

  const DWORD wr = ::WaitForSingleObject(m_Mutex, INFINITE);
  if (wr == WAIT_OBJECT_0 || wr == WAIT_ABANDONED) {
    m_Ring->header.magic        = kShmLogMagic;
    m_Ring->header.version      = kShmLogVersion;
    m_Ring->header.head         = 0;
    m_Ring->header.tail         = 0;
    m_Ring->header.count        = 0;
    m_Ring->header.droppedCount = 0;
    ::ReleaseMutex(m_Mutex);
  }
}

void ShmLogChannel::open(const std::string& name)
{
  close();

  const std::wstring shmName   = buildKernelName(L"Local\\usvfs_log_shm_", name);
  const std::wstring mutexName = buildKernelName(L"Local\\usvfs_log_mutex_", name);
  const std::wstring semName   = buildKernelName(L"Local\\usvfs_log_sem_", name);

  m_Mapping = ::OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, shmName.c_str());
  if (m_Mapping == nullptr) {
    throw std::runtime_error("failed to open shm log file mapping");
  }

  m_Ring = static_cast<ShmLogRingBuffer*>(::MapViewOfFile(
      m_Mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(ShmLogRingBuffer)));
  if (m_Ring == nullptr) {
    close();
    throw std::runtime_error("failed to map shm log ring buffer");
  }

  m_Mutex = ::OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, mutexName.c_str());
  if (m_Mutex == nullptr) {
    close();
    throw std::runtime_error("failed to open shm log mutex");
  }

  m_Semaphore =
      ::OpenSemaphoreW(SYNCHRONIZE | SEMAPHORE_MODIFY_STATE, FALSE, semName.c_str());
  if (m_Semaphore == nullptr) {
    close();
    throw std::runtime_error("failed to open shm log semaphore");
  }

  m_IsOwner = false;
}

void ShmLogChannel::repairIfCorruptLocked() noexcept
{
  auto& h = m_Ring->header;
  if (h.magic != kShmLogMagic || h.version != kShmLogVersion ||
      h.head >= ShmLogRingBuffer::kCapacity || h.tail >= ShmLogRingBuffer::kCapacity ||
      h.count > ShmLogRingBuffer::kCapacity ||
      ((h.tail + h.count) % ShmLogRingBuffer::kCapacity) != h.head) {
    h.magic        = kShmLogMagic;
    h.version      = kShmLogVersion;
    h.head         = 0;
    h.tail         = 0;
    h.count        = 0;
    h.droppedCount = 0;
  }
}

DWORD ShmLogChannel::lockMutex(DWORD timeoutMs) noexcept
{
  if (m_Mutex == nullptr || m_Ring == nullptr) {
    return WAIT_FAILED;
  }
  const DWORD wr = ::WaitForSingleObject(m_Mutex, timeoutMs);
  if (wr == WAIT_ABANDONED) {
    repairIfCorruptLocked();
  }
  return wr;
}

bool ShmLogChannel::push(const char* data, size_t len) noexcept
{
  if (data == nullptr) {
    return false;
  }
  const DWORD wr = lockMutex(kMutexTimeoutMs);
  if (wr != WAIT_OBJECT_0 && wr != WAIT_ABANDONED) {
    return false;
  }

  repairIfCorruptLocked();
  auto& h = m_Ring->header;
  if (h.count == ShmLogRingBuffer::kCapacity) {
    // Overwrite oldest entry so writers never block and recent errors stay visible.
    h.tail = static_cast<uint32_t>((h.tail + 1) % ShmLogRingBuffer::kCapacity);
    ++h.droppedCount;
    --h.count;
  }

  const size_t copyLen = std::min(len, sizeof(ShmLogSlot::data));
  auto& slot           = m_Ring->slots[h.head];
  slot.len             = static_cast<uint32_t>(copyLen);
  if (copyLen > 0) {
    std::memcpy(slot.data, data, copyLen);
  }
  h.head = static_cast<uint32_t>((h.head + 1) % ShmLogRingBuffer::kCapacity);
  ++h.count;

  ::ReleaseMutex(m_Mutex);
  // Ignore ERROR_TOO_MANY_POSTS when semaphore is already at kCapacity.
  ::ReleaseSemaphore(m_Semaphore, 1, nullptr);
  return true;
}

bool ShmLogChannel::tryPop(char* buffer, size_t bufferSize) noexcept
{
  if (buffer == nullptr || bufferSize == 0) {
    return false;
  }
  const DWORD wr = lockMutex(kMutexTimeoutMs);
  if (wr != WAIT_OBJECT_0 && wr != WAIT_ABANDONED) {
    return false;
  }

  repairIfCorruptLocked();
  auto& h = m_Ring->header;
  if (h.droppedCount > 0) {
    const uint32_t dropped = h.droppedCount;
    h.droppedCount         = 0;
    const int n = std::snprintf(
        buffer, bufferSize,
        "level=warn logger=usvfs msg=\"debug messages dropped\" dropped=%u", dropped);
    if (n < 0) {
      buffer[0] = '\0';
    }
    ::ReleaseMutex(m_Mutex);
    return true;
  }

  if (h.count == 0) {
    ::ReleaseMutex(m_Mutex);
    return false;
  }

  const auto& slot     = m_Ring->slots[h.tail];
  const size_t safeLen = std::min<size_t>(slot.len, sizeof(slot.data));
  const size_t copyLen = std::min(safeLen, bufferSize - 1);
  if (copyLen > 0) {
    std::memcpy(buffer, slot.data, copyLen);
  }
  buffer[copyLen] = '\0';
  h.tail          = static_cast<uint32_t>((h.tail + 1) % ShmLogRingBuffer::kCapacity);
  --h.count;

  ::ReleaseMutex(m_Mutex);
  // Keep semaphore count aligned without blocking.
  ::WaitForSingleObject(m_Semaphore, 0);
  return true;
}

bool ShmLogChannel::waitForMessage(DWORD timeoutMs) const noexcept
{
  if (m_Semaphore == nullptr) {
    return false;
  }
  return ::WaitForSingleObject(m_Semaphore, timeoutMs) == WAIT_OBJECT_0;
}

void ShmLogChannel::wakeWaiters() const noexcept
{
  if (m_Semaphore != nullptr) {
    ::ReleaseSemaphore(m_Semaphore, 1, nullptr);
  }
}

}  // namespace usvfs::detail

namespace
{

// Intentionally leaked heap lock and holder avoid static-destruction-order UB
// during DLL_PROCESS_DETACH while keeping SHMLogger::free() vs get() race-free.
SRWLOCK* loggerInstanceLock() noexcept
{
  static SRWLOCK* const lock = []() {
    auto* p = new SRWLOCK;
    ::InitializeSRWLock(p);
    return p;
  }();
  return lock;
}

std::shared_ptr<SHMLogger>& loggerInstanceSlot() noexcept
{
  static auto* const slot = new std::shared_ptr<SHMLogger>();
  return *slot;
}

}  // namespace

SHMLogger::owner_t SHMLogger::owner;
SHMLogger::client_t SHMLogger::client;

SHMLogger::SHMLogger(owner_t, const std::string& queueName)
    : m_QueueName(queueName), m_IsOwner(true)
{
  m_LogChannel.create(queueName);
}

SHMLogger::SHMLogger(client_t, const std::string& queueName)
    : m_QueueName(queueName), m_IsOwner(false)
{
  m_LogChannel.open(queueName);
}

SHMLogger::~SHMLogger()
{
  m_Stopping.store(true, std::memory_order_release);
  if (m_IsOwner) {
    m_LogChannel.close();
  }
}

bool SHMLogger::isInstantiated()
{
  SRWLOCK* lock = loggerInstanceLock();
  ::AcquireSRWLockShared(lock);
  const bool present = (loggerInstanceSlot() != nullptr);
  ::ReleaseSRWLockShared(lock);
  return present;
}

std::shared_ptr<SHMLogger> SHMLogger::instancePtr()
{
  SRWLOCK* lock = loggerInstanceLock();
  ::AcquireSRWLockShared(lock);
  std::shared_ptr<SHMLogger> copy = loggerInstanceSlot();
  ::ReleaseSRWLockShared(lock);
  return copy;
}

SHMLogger& SHMLogger::create(const char* instanceName)
{
  SRWLOCK* lock = loggerInstanceLock();
  ::AcquireSRWLockExclusive(lock);
  auto& slot = loggerInstanceSlot();
  if (slot != nullptr) {
    ::ReleaseSRWLockExclusive(lock);
    throw std::runtime_error("duplicate shm logger instantiation");
  }
  const std::string queueName = std::string("__shm_sink_") + instanceName;
  std::shared_ptr<SHMLogger> created;
  try {
    created.reset(new SHMLogger(owner, queueName), [](SHMLogger* p) {
      delete p;
    });
  } catch (...) {
    ::ReleaseSRWLockExclusive(lock);
    throw;
  }
  slot = created;
  ::ReleaseSRWLockExclusive(lock);
  atexit([]() {
    SHMLogger::free();
  });
  return *created;
}

SHMLogger& SHMLogger::open(const char* instanceName)
{
  SRWLOCK* lock = loggerInstanceLock();
  ::AcquireSRWLockExclusive(lock);
  auto& slot = loggerInstanceSlot();
  if (slot != nullptr) {
    ::ReleaseSRWLockExclusive(lock);
    throw std::runtime_error("duplicate shm logger instantiation");
  }
  const std::string queueName = std::string("__shm_sink_") + instanceName;
  std::shared_ptr<SHMLogger> created;
  try {
    created.reset(new SHMLogger(client, queueName), [](SHMLogger* p) {
      delete p;
    });
  } catch (...) {
    ::ReleaseSRWLockExclusive(lock);
    throw;
  }
  slot = created;
  ::ReleaseSRWLockExclusive(lock);
  return *created;
}

void SHMLogger::free()
{
  std::shared_ptr<SHMLogger> old;
  {
    SRWLOCK* lock = loggerInstanceLock();
    ::AcquireSRWLockExclusive(lock);
    old = std::move(loggerInstanceSlot());
    ::ReleaseSRWLockExclusive(lock);
  }
  if (old != nullptr) {
    old->m_Stopping.store(true, std::memory_order_release);
    old->m_LogChannel.wakeWaiters();
  }
}

bool SHMLogger::tryGet(char* buffer, size_t bufferSize)
{
  return m_LogChannel.tryPop(buffer, bufferSize);
}

bool SHMLogger::get(char* buffer, size_t bufferSize)
{
  if (buffer == nullptr || bufferSize == 0) {
    return false;
  }
  while (!m_Stopping.load(std::memory_order_acquire)) {
    if (m_LogChannel.tryPop(buffer, bufferSize)) {
      return true;
    }
    if (m_Stopping.load(std::memory_order_acquire)) {
      break;
    }
    m_LogChannel.waitForMessage(kWaitSliceMs);
  }
  buffer[0] = '\0';
  return false;
}

usvfs::sinks::shm_sink::shm_sink(const char* queueName) : m_DroppedMessages(0)
{
  m_LogChannel.open(std::string("__shm_sink_") + queueName);
}

void usvfs::sinks::shm_sink::flush_() {}

void usvfs::sinks::shm_sink::sink_it_(const spdlog::details::log_msg& msg)
{
  const int droppedMessages = m_DroppedMessages.exchange(0, std::memory_order_acq_rel);
  if (droppedMessages > 0) {
    spdlog::details::log_msg dropMsg = msg;
    dropMsg.level                    = spdlog::level::warn;
    std::string dropLine;
    usvfs::log::formatLogfmtLine(dropMsg, "debug messages dropped", dropLine);
    usvfs::log::appendLogfmtField(dropLine, "dropped", std::to_string(droppedMessages));
    char slotBuf[sizeof(usvfs::detail::ShmLogSlot::data)];
    const size_t safeLen =
        usvfs::log::truncateLogfmtLine(dropLine, sizeof(slotBuf), slotBuf);
    if (!m_LogChannel.push(slotBuf, safeLen)) {
      m_DroppedMessages.fetch_add(droppedMessages, std::memory_order_relaxed);
    }
  }

  std::string message{msg.payload};

  // blacklist %USERNAME% because PII
  static const std::string username = []() {
    const char* env = std::getenv("USERNAME");
    return env != nullptr ? std::string(env) : std::string();
  }();
  if (!username.empty()) {
    replaceAsciiCaseInsensitive(message, std::string("\\") + username, "\\USERNAME");
    replaceAsciiCaseInsensitive(message, std::string("/") + username, "/USERNAME");
  }

  std::string formatted;
  size_t start = 0;
  while (start < message.size()) {
    const size_t end = message.find_first_of("\r\n", start);
    if (end == std::string::npos) {
      usvfs::log::formatLogfmtLine(msg, std::string_view(message).substr(start),
                                   formatted);
      output(msg.level, formatted);
      break;
    }
    if (end > start) {
      usvfs::log::formatLogfmtLine(msg, std::string_view(message).substr(start, end - start),
                                   formatted);
      output(msg.level, formatted);
    }
    start = message.find_first_not_of("\r\n", end);
    if (start == std::string::npos) {
      break;
    }
  }
  if (message.empty()) {
    usvfs::log::formatLogfmtLine(msg, {}, formatted);
    output(msg.level, formatted);
  }
}

void usvfs::sinks::shm_sink::output(spdlog::level::level_enum /*lev*/,
                                    const std::string& message)
{
  const size_t lastNonBreak = message.find_last_not_of("\r\n");
  if (lastNonBreak == std::string::npos) {
    return;
  }
  const std::string_view trimmed(message.data(), lastNonBreak + 1);
  char slotBuf[sizeof(usvfs::detail::ShmLogSlot::data)];
  const size_t safeLen =
      usvfs::log::truncateLogfmtLine(trimmed, sizeof(slotBuf), slotBuf);

  if (!m_LogChannel.push(slotBuf, safeLen)) {
    m_DroppedMessages.fetch_add(1, std::memory_order_relaxed);
  }
}

void __cdecl boost::interprocess::ipcdetail::get_shared_dir(std::string& shared_dir)
{
  PWSTR path = nullptr;
  if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, NULL, &path))) {
    _bstr_t bPath(path);
    shared_dir = (char*)bPath;
    shared_dir += "\\USVFS";
    ::CoTaskMemFree(path);
  } else {
    shared_dir = "C:\\ProgramData\\USVFS";
  }
  boost::filesystem::path boostPath(shared_dir);
  if (!boost::filesystem::exists(boostPath))
    boost::filesystem::create_directories(boostPath);
}
