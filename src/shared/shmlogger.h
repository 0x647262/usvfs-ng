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
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>

#include <spdlog/details/null_mutex.h>
#include <spdlog/sinks/base_sink.h>

#include "logging.h"
#include "windows_sane.h"

namespace usvfs::detail
{

struct ShmLogSlot
{
  uint32_t len;
  char data[508];
};
static_assert(sizeof(ShmLogSlot) == 512,
              "ShmLogSlot must be 512 bytes for x86/x64 parity");

struct ShmLogHeader
{
  uint32_t magic;
  uint32_t version;
  uint32_t head;
  uint32_t tail;
  uint32_t count;
  uint32_t droppedCount;
  uint32_t reserved[10];
};
static_assert(sizeof(ShmLogHeader) == 64,
              "ShmLogHeader must be 64 bytes for x86/x64 parity");

struct ShmLogRingBuffer
{
  static constexpr size_t kCapacity = 1024;
  static constexpr size_t kSlotSize = sizeof(ShmLogSlot);

  ShmLogHeader header;
  ShmLogSlot slots[kCapacity];
};
static_assert(sizeof(ShmLogRingBuffer) == 64 + 1024 * 512,
              "ShmLogRingBuffer layout must match across x86/x64");

class ShmLogChannel
{
public:
  ShmLogChannel() = default;
  ~ShmLogChannel();

  ShmLogChannel(const ShmLogChannel&)            = delete;
  ShmLogChannel& operator=(const ShmLogChannel&) = delete;

  void create(const std::string& name);
  void open(const std::string& name);
  void close() noexcept;

  bool push(const char* data, size_t len) noexcept;
  bool tryPop(char* buffer, size_t bufferSize) noexcept;
  bool waitForMessage(DWORD timeoutMs) const noexcept;
  void wakeWaiters() const noexcept;

  bool isOpen() const noexcept { return m_Ring != nullptr; }
  bool isOwner() const noexcept { return m_IsOwner; }

private:
  void repairIfCorruptLocked() noexcept;
  DWORD lockMutex(DWORD timeoutMs) noexcept;

  HANDLE m_Mapping         = nullptr;
  HANDLE m_Mutex           = nullptr;
  HANDLE m_Semaphore       = nullptr;
  ShmLogRingBuffer* m_Ring = nullptr;
  bool m_IsOwner           = false;
};

}  // namespace usvfs::detail

namespace usvfs::sinks
{
class shm_sink : public spdlog::sinks::base_sink<spdlog::details::null_mutex>
{
public:
  shm_sink(const char* queueName);

protected:
  void sink_it_(const spdlog::details::log_msg& msg) override;
  void output(spdlog::level::level_enum lev, const std::string& message);
  void flush_() override;

private:
  usvfs::detail::ShmLogChannel m_LogChannel;
  std::atomic<int> m_DroppedMessages;
};

}  // namespace usvfs::sinks

class SHMLogger
{
public:
  static const size_t MESSAGE_COUNT = usvfs::detail::ShmLogRingBuffer::kCapacity;
  static const size_t MESSAGE_SIZE  = usvfs::detail::ShmLogRingBuffer::kSlotSize;

  static SHMLogger& create(const char* instanceName);
  static SHMLogger& open(const char* instanceName);
  static void free();

  static bool isInstantiated();
  static std::shared_ptr<SHMLogger> instancePtr();

  static inline SHMLogger& instance()
  {
    auto ptr = instancePtr();
    if (!ptr) {
      throw std::runtime_error("shm logger not instantiated");
    }

    return *ptr;
  }

  void log(LogLevel logLevel, const std::string& message);
  bool tryGet(char* buffer, size_t bufferSize);
  bool get(char* buffer, size_t bufferSize);

private:
  struct owner_t
  {};
  static owner_t owner;

  struct client_t
  {};
  static client_t client;

private:
  SHMLogger(owner_t, const std::string& instanceName);
  SHMLogger(client_t, const std::string& instanceName);

  SHMLogger(const SHMLogger&)            = delete;
  SHMLogger& operator=(const SHMLogger&) = delete;

  ~SHMLogger();

private:
  usvfs::detail::ShmLogChannel m_LogChannel;
  std::string m_QueueName;
  std::atomic<bool> m_Stopping{false};
  bool m_IsOwner = false;
};
