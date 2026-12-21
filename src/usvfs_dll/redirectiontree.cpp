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
#include "redirectiontree.h"

std::ostream& usvfs::operator<<(std::ostream& stream, const RedirectionData& data)
{
  if (!data.linkTarget.empty()) {
    stream << data.linkTarget;
  } else if (data.prefixIndex != kNoPrefix) {
    stream << "<prefix:" << data.prefixIndex << ">";
  }
  return stream;
}

void usvfs::dumpTree(std::ostream& stream, const RedirectionTreeContainer& container,
                     const RedirectionTree& tree, int level)
{
  std::string scratch;
  const std::string_view target = resolveTargetUtf8(container, tree, scratch);
  stream << std::string(static_cast<size_t>(level), ' ') << tree.nameView() << " -> "
         << target << "\n";
  tree.forEachChild([&](const RedirectionTree::NodePtrT& child) {
    dumpTree(stream, container, *child, level + 1);
  });
}
