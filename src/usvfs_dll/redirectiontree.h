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

#include <cstdint>
#include <limits>
#include <ostream>
#include <string>
#include <string_view>

#include <directory_tree.h>
#include <tree_container.h>

namespace usvfs
{

namespace shared
{
  static const TreeFlags FLAG_CREATETARGET = FLAG_FIRSTUSERFLAG + 0x00;
}

static constexpr uint32_t kNoPrefix = std::numeric_limits<uint32_t>::max();

struct RedirectionDataLocal
{
  RedirectionDataLocal(const char* target, uint32_t prefix = kNoPrefix)
      : linkTarget(target ? target : ""), prefixIndex(prefix)
  {}

  RedirectionDataLocal(const std::string& target, uint32_t prefix = kNoPrefix)
      : linkTarget(target), prefixIndex(prefix)
  {}

  static RedirectionDataLocal fromPrefix(uint32_t prefixIdx)
  {
    return RedirectionDataLocal(std::string{}, prefixIdx);
  }

  std::string linkTarget;
  uint32_t prefixIndex{kNoPrefix};
};

struct RedirectionData
{
  RedirectionData(const RedirectionData& reference,
                  const shared::VoidAllocatorT& allocator)
      : linkTarget(reference.linkTarget.c_str(), allocator),
        prefixIndex(reference.prefixIndex)
  {}

  RedirectionData(const RedirectionDataLocal& reference,
                  const shared::VoidAllocatorT& allocator)
      : linkTarget(reference.linkTarget.c_str(), allocator),
        prefixIndex(reference.prefixIndex)
  {}

  RedirectionData(const char* target, const shared::VoidAllocatorT& allocator)
      : linkTarget(target, allocator), prefixIndex(kNoPrefix)
  {}

  bool hasTarget() const noexcept
  {
    return !linkTarget.empty() || prefixIndex != kNoPrefix;
  }

  shared::StringT linkTarget;
  uint32_t prefixIndex{kNoPrefix};
};

std::ostream& operator<<(std::ostream& stream, const RedirectionData& data);

template <>
inline void shared::dataAssign<RedirectionData>(RedirectionData& destination,
                                                const RedirectionData& source)
{
  destination.linkTarget.assign(source.linkTarget.c_str());
  destination.prefixIndex = source.prefixIndex;
}

template <>
inline RedirectionData
shared::createDataEmpty<RedirectionData>(const VoidAllocatorT& allocator)
{
  return RedirectionData("", allocator);
}

template <typename T>
struct shared::SHMDataCreator<RedirectionData, T>
{
  static RedirectionData create(T source, const VoidAllocatorT& allocator)
  {
    return RedirectionData(source, allocator);
  }
};

template <>
struct shared::SHMDataCreator<RedirectionData, RedirectionData>
{
  static RedirectionData create(const RedirectionData& source,
                                const VoidAllocatorT& allocator)
  {
    return RedirectionData(source, allocator);
  }
};

using RedirectionTree          = shared::DirectoryTree<RedirectionData>;
using RedirectionTreeContainer = shared::TreeContainer<RedirectionTree>;

// Resolves a node's full UTF-8 link target: returns `linkTarget` directly if
// stored verbatim, or reconstructs `prefixAt(prefixIndex) + node.nameView()`
// into `scratch` when compactly interned.
inline std::string_view resolveTargetUtf8(const RedirectionTreeContainer& table,
                                          const RedirectionTree& node,
                                          std::string& scratch)
{
  const RedirectionData& data = node.data();
  if (!data.linkTarget.empty()) {
    return {data.linkTarget.data(), data.linkTarget.size()};
  }
  if (data.prefixIndex != kNoPrefix) {
    const std::string_view prefix = table.prefixAt(data.prefixIndex);
    const std::string_view leaf   = node.nameView();
    scratch.clear();
    scratch.reserve(prefix.size() + leaf.size());
    scratch.append(prefix);
    scratch.append(leaf);
    return scratch;
  }
  return {};
}

void dumpTree(std::ostream& stream, const RedirectionTreeContainer& container,
              const RedirectionTree& tree, int level = 0);

inline void dumpTree(std::ostream& stream, const RedirectionTreeContainer& container)
{
  dumpTree(stream, container, *container.get(), 0);
}

}  // namespace usvfs
