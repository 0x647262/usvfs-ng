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
#include "hookcallcontext.h"

namespace usvfs
{

std::atomic<bool> g_HooksDisabled{false};
thread_local uint32_t t_ActiveGroups = 0;
thread_local uint64_t t_ActiveHooks  = 0;

namespace
{
  constexpr uint32_t groupBit(MutExHookGroup group) noexcept
  {
    return 1u << static_cast<uint32_t>(group);
  }

  bool acquireGroup(MutExHookGroup group) noexcept
  {
    if (group == MutExHookGroup::NO_GROUP) {
      return true;
    }
    const uint32_t bit    = groupBit(group);
    const uint32_t allBit = groupBit(MutExHookGroup::ALL_GROUPS);
    if ((t_ActiveGroups & (bit | allBit)) != 0) {
      return false;
    }
    t_ActiveGroups |= bit;
    return true;
  }

  void releaseGroup(MutExHookGroup group) noexcept
  {
    if (group != MutExHookGroup::NO_GROUP) {
      t_ActiveGroups &= ~groupBit(group);
    }
  }
}  // namespace

HookCallContext::HookCallContext()
    : m_LastError(::GetLastError()), m_Active(true), m_OwnsGroup(false),
      m_Group(MutExHookGroup::NO_GROUP)
{}

HookCallContext::HookCallContext(MutExHookGroup group)
    : m_LastError(::GetLastError()), m_Active(acquireGroup(group)),
      m_OwnsGroup(m_Active && group != MutExHookGroup::NO_GROUP), m_Group(group)
{}

HookCallContext::HookCallContext(PreAcquiredTag, MutExHookGroup group,
                                 DWORD lastError) noexcept
    : m_LastError(lastError), m_Active(true), m_OwnsGroup(false), m_Group(group)
{}

HookCallContext::~HookCallContext()
{
  if (m_OwnsGroup) {
    releaseGroup(m_Group);
  }
  ::SetLastError(m_LastError);
}

void HookCallContext::restoreLastError()
{
  ::SetLastError(m_LastError);
}

void HookCallContext::updateLastError(DWORD lastError)
{
  m_LastError = lastError;
}

bool HookCallContext::active() const noexcept
{
  return m_Active;
}

FunctionGroupLock::FunctionGroupLock(MutExHookGroup group) noexcept
    : m_Group(group), m_Active(acquireGroup(group))
{}

FunctionGroupLock::~FunctionGroupLock() noexcept
{
  if (m_Active) {
    releaseGroup(m_Group);
  }
}

}  // namespace usvfs
