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

#include <string_view>

#include "hookcontext.h"
#include "redirectiontree.h"
#include <windows_sane.h>

namespace usvfs
{

/**
 * @brief Handles virtual file and static recursive directory linking into the
 *        shared redirection and inverse trees.
 */
class VirtualLinker
{
public:
  static bool shouldAddToInverseTree(std::string_view name);

  static bool assertPathExists(RedirectionTreeContainer& table, LPCWSTR path);

  static BOOL linkFile(HookContext& context, LPCWSTR source, LPCWSTR destination,
                       unsigned int flags);

  static BOOL linkDirectoryStatic(HookContext& context, LPCWSTR source,
                                  LPCWSTR destination, unsigned int flags);
};

}  // namespace usvfs
