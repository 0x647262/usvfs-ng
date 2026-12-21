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

#include "exceptionex.h"
#include "logging.h"
#include "shared_memory.h"
#include "stringutils.h"
#include "unicode_case.h"
#include "wildcard.h"

// simplify unit tests by allowing access to private members
#ifndef PRIVATE
#define PRIVATE private
#endif  // PRIVATE

namespace usvfs::shared
{

template <typename T, typename U>
struct SHMDataCreator
{
  static T create(const U& source, const VoidAllocatorT& allocator)
  {
    return T(source, allocator);
  }
};

template <typename T, typename U>
T createData(const U& source, const VoidAllocatorT& allocator)
{
  return SHMDataCreator<T, U>::create(source, allocator);
}

template <typename T>
T createDataEmpty(const VoidAllocatorT& allocator);

template <typename T>
void dataAssign(T& destination, const T& source);

// crappy little workaround for fs::path iterating over path separators
fs::path::iterator nextIter(const fs::path::iterator& iter,
                            const fs::path::iterator& end);

void advanceIter(fs::path::iterator& iter, const fs::path::iterator& end);

// Zero-alloc view-based path component decomposer.
class DecomposablePathView
{
public:
  explicit DecomposablePathView(std::string_view s) noexcept
      : m_s(s), m_begin(0), m_end(0)
  {
    m_end = nextSeparator(m_begin);
    if (m_end == 0 && !m_s.empty()) {
      next();
    }
  }

  bool next() noexcept
  {
    for (;;) {
      if (m_end >= m_s.size()) {
        m_begin = m_end;
        return false;
      }

      m_begin = m_end + 1;
      m_end   = nextSeparator(m_begin);

      const auto c = current();
      if (!c.empty() && c != "\\" && c != "/" && c != ".") {
        return true;
      }
    }
  }

  bool peekNext() const noexcept
  {
    auto copy = *this;
    return copy.next();
  }

  std::string_view current() const noexcept
  {
    return m_s.substr(m_begin, m_end - m_begin);
  }

private:
  std::string_view m_s;
  std::size_t m_begin, m_end;

  std::size_t nextSeparator(std::size_t from) const noexcept
  {
    while (from < m_s.size()) {
      if (m_s[from] == '/' || m_s[from] == '\\') {
        break;
      }
      ++from;
    }
    return from;
  }
};

// decomposes a path into its components
class DecomposablePath
{
public:
  explicit DecomposablePath(std::string s) : m_s(std::move(s)), m_begin(0), m_end(0)
  {
    m_end = nextSeparator(m_begin);
  }

  bool next()
  {
    for (;;) {
      if (m_end >= m_s.size()) {
        m_begin = m_end;
        return false;
      }

      m_begin = m_end + 1;
      m_end   = nextSeparator(m_begin);

      const auto c = current();
      if (!c.empty() && c != "\\" && c != "/" && c != ".") {
        return true;
      }
    }
  }

  bool peekNext() const
  {
    auto copy = *this;
    return copy.next();
  }

  std::string_view current() const { return {m_s.data() + m_begin, m_end - m_begin}; }

private:
  const std::string m_s;
  std::size_t m_begin, m_end;

  std::size_t nextSeparator(std::size_t from) const
  {
    while (from < m_s.size()) {
      if (m_s[from] == '/' || m_s[from] == '\\') {
        break;
      }
      ++from;
    }
    return from;
  }
};

namespace bi  = boost::interprocess;
namespace bmi = boost::multi_index;

typedef uint8_t TreeFlags;

static const TreeFlags FLAG_DIRECTORY     = 0x01;
static const TreeFlags FLAG_DUMMY         = 0x02;
static const TreeFlags FLAG_FIRSTUSERFLAG = 0x10;

struct MissingThrowT
{};
static const MissingThrowT MissingThrow = MissingThrowT();

template <typename NodeDataT>
class TreeContainer;

/**
 * Compact representation of a directory tree node stored in shared memory:
 *   - Single-copy node names: NodeMapT stores NodePtrT directly and extracts
 *     keys via NodeNameKey (no duplicate StringT key per entry).
 *   - Lazy leaf allocation: m_Nodes is an OffsetPtrT<NodeMapT> allocated only
 *     when the first child is inserted (nullptr for all leaf file nodes).
 */
template <typename NodeDataT>
class DirectoryTree
{
  template <typename T>
  friend class TreeContainer;

public:
  struct CILess
  {
    using is_transparent = void;

    template <typename U, typename V>
    bool operator()(const U& lhs, const V& rhs) const noexcept
    {
      return utf8CompareCaseInsensitive(toView(lhs), toView(rhs)) < 0;
    }

  private:
    static std::string_view toView(const StringT& s) noexcept
    {
      return {s.data(), s.size()};
    }
    static std::string_view toView(const std::string& s) noexcept { return s; }
    static std::string_view toView(const char* s) noexcept
    {
      return s != nullptr ? std::string_view(s) : std::string_view{};
    }
    static std::string_view toView(std::string_view s) noexcept { return s; }
  };

  typedef DirectoryTree<NodeDataT> NodeT;
  typedef bi::deleter<NodeT, SegmentManagerT> DeleterT;
  typedef NodeDataT DataT;

  typedef bi::shared_ptr<NodeT, VoidAllocatorT, DeleterT> NodePtrT;
  typedef bi::weak_ptr<NodeT, VoidAllocatorT, DeleterT> WeakPtrT;

  struct NodeNameKey
  {
    using result_type = std::string_view;

    result_type operator()(const NodePtrT& ptr) const noexcept
    {
      return ptr->nameView();
    }
  };

  typedef typename VoidAllocatorT::template rebind<NodePtrT>::other NodePtrAllocatorT;

  typedef bmi::multi_index_container<
      NodePtrT, bmi::indexed_by<bmi::ordered_unique<NodeNameKey, CILess>>,
      NodePtrAllocatorT>
      NodeMapT;
  typedef typename NodeMapT::iterator file_iterator;
  typedef typename NodeMapT::const_iterator const_file_iterator;

  typedef std::function<void(const NodePtrT&)> VisitorFunction;

  DirectoryTree()                       = delete;
  DirectoryTree(const NodeT& reference) = delete;
  DirectoryTree(NodeT&& reference)      = delete;
  NodeT& operator=(NodeT reference)     = delete;

  /**
   * @brief construct a new node to be inserted in an existing tree
   **/
  DirectoryTree(std::string_view name, TreeFlags flags, const NodePtrT& parent,
                const NodeDataT& data, const VoidAllocatorT& allocator)
      : m_Flags(flags),
        m_Parent(parent),
        m_Self(),
        m_Name(name.begin(), name.end(), allocator),
        m_Data(data),
        m_Nodes(nullptr)
  {}

  ~DirectoryTree()
  {
    if (m_Nodes != nullptr) {
      m_Nodes->clear();
      SegmentManagerT* segMgr = m_Name.get_allocator().get_segment_manager();
      segMgr->destroy_ptr(m_Nodes.get());
      m_Nodes = nullptr;
    }
  }

  NodePtrT parent() const { return m_Parent.lock(); }

  fs::path path() const
  {
    if (m_Parent.lock().get() == nullptr) {
      if (m_Name.size() == 0) {
        return fs::path();
      } else {
        return fs::path(m_Name.c_str()) / "\\";
      }
    } else {
      return m_Parent.lock()->path() / m_Name.c_str();
    }
  }

  const NodeDataT& data() const { return m_Data; }

  std::string name() const { return m_Name.c_str(); }

  std::string_view nameView() const noexcept { return {m_Name.data(), m_Name.size()}; }

  void setFlag(TreeFlags flag, bool enabled = true)
  {
    m_Flags = enabled ? m_Flags | flag : m_Flags & ~flag;
  }

  bool hasFlag(TreeFlags flag) const { return (m_Flags & flag) != 0; }

  bool isDirectory() const { return hasFlag(FLAG_DIRECTORY); }

  bool hasChildren() const noexcept { return m_Nodes != nullptr && !m_Nodes->empty(); }

  size_t numNodes() const noexcept { return m_Nodes != nullptr ? m_Nodes->size() : 0; }

  size_t numNodesRecursive() const
  {
    size_t result = numNodes() + 1;
    if (m_Nodes != nullptr) {
      for (const auto& child : *m_Nodes) {
        result += child->numNodesRecursive();
      }
    }
    return result;
  }

  template <typename Fn>
  void forEachChild(Fn&& fn) const
  {
    if (m_Nodes != nullptr) {
      for (const auto& child : *m_Nodes) {
        fn(child);
      }
    }
  }

  // Zero-refcount, non-recursive iteration over direct children matching `pattern`.
  // Fast paths:
  //   - empty / "*" / "*.*": direct iteration
  //   - no wildcards (*?<>"): single O(log N) lookup
  //   - wildcard: linear scan with wildcard::Match
  template <typename Fn>
  void forEachDirectChildMatchingRaw(std::string_view pattern, Fn&& fn) const
  {
    if (m_Nodes == nullptr) {
      return;
    }
    if (pattern.empty() || pattern == "*" || pattern == "*.*") {
      for (const auto& child : *m_Nodes) {
        fn(child.get().get());
      }
      return;
    }
    if (pattern.find_first_of("*?<>\"") == std::string_view::npos) {
      auto it = m_Nodes->find(pattern);
      if (it != m_Nodes->end()) {
        fn((*it).get().get());
      }
      return;
    }
    for (const auto& child : *m_Nodes) {
      if (wildcard::Match(child->nameView(), pattern)) {
        fn(child.get().get());
      }
    }
  }

  NodePtrT findNode(std::string_view utf8Path)
  {
    DecomposablePathView dp(utf8Path);
    return findNodeView(dp);
  }

  const NodePtrT findNode(std::string_view utf8Path) const
  {
    DecomposablePathView dp(utf8Path);
    return findNodeView(dp);
  }

  NodePtrT findNode(const char* utf8Path)
  {
    return findNode(std::string_view(utf8Path ? utf8Path : ""));
  }

  const NodePtrT findNode(const char* utf8Path) const
  {
    return findNode(std::string_view(utf8Path ? utf8Path : ""));
  }

  template <typename Visitor>
  void visitPath(std::string_view utf8Path, Visitor&& visitor) const
  {
    DecomposablePathView dp(utf8Path);
    const NodeT* current = this;
    while (!dp.current().empty() && current->m_Nodes != nullptr) {
      auto subNode = current->m_Nodes->find(dp.current());
      if (subNode == current->m_Nodes->end()) {
        break;
      }
      visitor(*subNode);
      current = (*subNode).get().get();
      if (!dp.next()) {
        break;
      }
    }
  }

  // Zero-refcount raw pointer lookup: never copies bi::shared_ptr or mutates
  // SHM control-block refcounts (safe for lock-free/seqlock readers).
  const NodeT* findNodeRaw(std::string_view utf8Path) const noexcept
  {
    DecomposablePathView dp(utf8Path);
    if (dp.current().empty()) {
      return nullptr;
    }
    const NodeT* current = this;
    for (;;) {
      if (current->m_Nodes == nullptr) {
        return nullptr;
      }
      auto subNode = current->m_Nodes->find(dp.current());
      if (subNode == current->m_Nodes->end()) {
        return nullptr;
      }
      const NodeT* raw = (*subNode).get().get();
      if (!dp.next()) {
        return raw;
      }
      current = raw;
    }
  }

  // Zero-refcount raw pointer visitor traversal along a UTF-8 path view.
  template <typename Visitor>
  void visitPathRaw(std::string_view utf8Path, Visitor&& visitor) const
  {
    DecomposablePathView dp(utf8Path);
    const NodeT* current = this;
    while (!dp.current().empty() && current->m_Nodes != nullptr) {
      auto subNode = current->m_Nodes->find(dp.current());
      if (subNode == current->m_Nodes->end()) {
        break;
      }
      const NodeT* raw = (*subNode).get().get();
      visitor(raw);
      current = raw;
      if (!dp.next()) {
        break;
      }
    }
  }

  NodePtrT findNode(const fs::path& path)
  {
    fs::path::iterator iter = path.begin();
    return findNode(path, iter);
  }

  const NodePtrT findNode(const fs::path& path) const
  {
    fs::path::iterator iter = path.begin();
    return findNode(path, iter);
  }

  void visitPath(const fs::path& path, const VisitorFunction& visitor) const
  {
    fs::path::iterator iter = path.begin();
    visitPath(path, iter, visitor);
  }

  NodePtrT node(std::string_view name, MissingThrowT) const
  {
    if (m_Nodes != nullptr) {
      auto iter = m_Nodes->find(name);
      if (iter != m_Nodes->end()) {
        return *iter;
      }
    }
    USVFS_THROW_EXCEPTION(node_missing_error());
  }

  NodePtrT node(std::string_view name)
  {
    if (m_Nodes == nullptr) {
      return NodePtrT();
    }
    auto iter = m_Nodes->find(name);
    return iter != m_Nodes->end() ? *iter : NodePtrT();
  }

  const NodePtrT node(std::string_view name, MissingThrowT)
  {
    if (m_Nodes != nullptr) {
      auto iter = m_Nodes->find(name);
      if (iter != m_Nodes->end()) {
        return *iter;
      }
    }
    USVFS_THROW_EXCEPTION(node_missing_error());
  }

  const NodePtrT node(std::string_view name) const
  {
    if (m_Nodes == nullptr) {
      return NodePtrT();
    }
    auto iter = m_Nodes->find(name);
    return iter != m_Nodes->end() ? *iter : NodePtrT();
  }

  bool exists(std::string_view name) const
  {
    return m_Nodes != nullptr && m_Nodes->find(name) != m_Nodes->end();
  }

  std::vector<NodePtrT> find(const std::string& pattern) const
  {
    std::vector<NodePtrT> result;
    const std::string_view patView(pattern);
    if (m_Nodes == nullptr) {
      return result;
    }

    // Fast path: exact leaf lookup with no wildcards or path separators.
    if (!patView.empty() && patView.find_first_of("*?<>\"/\\") == std::string_view::npos) {
      auto it = m_Nodes->find(patView);
      if (it != m_Nodes->end()) {
        result.push_back(*it);
      }
      return result;
    }

    size_t fixedPart = pattern.find_first_of("*?<>\"");

    if (fixedPart == 0) {
      fixedPart = std::string::npos;
    }
    if (fixedPart != std::string::npos) {
      fixedPart = pattern.find_last_of(R"(\/)", fixedPart);
    }

    if (fixedPart != std::string::npos) {
      NodePtrT n = findNode(patView.substr(0, fixedPart));
      if (n.get() != nullptr) {
        n->findLocal(result, patView.substr(fixedPart + 1));
      }
    } else {
      findLocal(result, patView);
    }

    return result;
  }

  file_iterator filesBegin()
  {
    return m_Nodes != nullptr ? m_Nodes->begin() : file_iterator{};
  }
  const_file_iterator filesBegin() const
  {
    return m_Nodes != nullptr ? m_Nodes->begin() : const_file_iterator{};
  }
  file_iterator filesEnd()
  {
    return m_Nodes != nullptr ? m_Nodes->end() : file_iterator{};
  }
  const_file_iterator filesEnd() const
  {
    return m_Nodes != nullptr ? m_Nodes->end() : const_file_iterator{};
  }

  file_iterator erase(file_iterator iter)
  {
    return m_Nodes != nullptr ? m_Nodes->erase(iter) : file_iterator{};
  }

  void clear()
  {
    if (m_Nodes != nullptr) {
      m_Nodes->clear();
    }
  }

  void removeFromTree()
  {
    if (auto par = parent()) {
      if (par->m_Nodes != nullptr) {
        auto self = par->m_Nodes->find(nameView());
        if (self != par->m_Nodes->end()) {
          par->erase(self);
        }
      }
    }
  }

  PRIVATE : NodeMapT* ensureNodes()
  {
    if (m_Nodes == nullptr) {
      SegmentManagerT* segMgr = m_Name.get_allocator().get_segment_manager();
      m_Nodes                 = segMgr->construct<NodeMapT>(bi::anonymous_instance)(
          VoidAllocatorT(segMgr));
    }
    return m_Nodes.get();
  }

  void set(const NodePtrT& value)
  {
    NodeMapT* nodes = ensureNodes();
    auto res        = nodes->emplace(value);
    if (!res.second) {
      nodes->replace(res.first, value);
    }
  }

  // O(1) amortized hint-end insert used by copyTree() when copying sorted children.
  void setHintEnd(const NodePtrT& value)
  {
    NodeMapT* nodes = ensureNodes();
    auto res        = nodes->emplace_hint(nodes->end(), value);
    if (res->get() != value.get()) {
      nodes->replace(res, value);
    }
  }

  WeakPtrT findRoot() const
  {
    if (m_Parent.lock().get() == nullptr) {
      return m_Self;
    } else {
      return m_Parent.lock()->findRoot();
    }
  }

  NodePtrT findNodeView(DecomposablePathView& dp)
  {
    if (dp.current().empty()) {
      return NodePtrT();
    }
    NodeT* current = this;
    for (;;) {
      if (current->m_Nodes == nullptr) {
        return NodePtrT();
      }
      auto subNode = current->m_Nodes->find(dp.current());
      if (subNode == current->m_Nodes->end()) {
        return NodePtrT();
      }
      if (!dp.next()) {
        return *subNode;
      }
      current = (*subNode).get().get();
    }
  }

  const NodePtrT findNodeView(DecomposablePathView& dp) const
  {
    if (dp.current().empty()) {
      return NodePtrT();
    }
    const NodeT* current = this;
    for (;;) {
      if (current->m_Nodes == nullptr) {
        return NodePtrT();
      }
      auto subNode = current->m_Nodes->find(dp.current());
      if (subNode == current->m_Nodes->end()) {
        return NodePtrT();
      }
      if (!dp.next()) {
        return *subNode;
      }
      current = (*subNode).get().get();
    }
  }

  NodePtrT findNode(const fs::path& name, fs::path::iterator& iter)
  {
    if (m_Nodes == nullptr) {
      return NodePtrT();
    }
    auto subNode = m_Nodes->find(std::string_view(iter->string()));
    advanceIter(iter, name.end());

    if (iter == name.end()) {
      return subNode != m_Nodes->end() ? *subNode : NodePtrT();
    }
    return subNode != m_Nodes->end() ? (*subNode)->findNode(name, iter) : NodePtrT();
  }

  const NodePtrT findNode(const fs::path& name, fs::path::iterator& iter) const
  {
    if (m_Nodes == nullptr) {
      return NodePtrT();
    }
    auto subNode = m_Nodes->find(std::string_view(iter->string()));
    advanceIter(iter, name.end());

    if (iter == name.end()) {
      return subNode != m_Nodes->end() ? *subNode : NodePtrT();
    }
    return subNode != m_Nodes->end() ? (*subNode)->findNode(name, iter) : NodePtrT();
  }

  void visitPath(const fs::path& path, fs::path::iterator& iter,
                 const VisitorFunction& visitor) const
  {
    if (m_Nodes == nullptr) {
      return;
    }
    auto subNode = m_Nodes->find(std::string_view(iter->string()));

    if (subNode != m_Nodes->end()) {
      visitor(*subNode);
      advanceIter(iter, path.end());
      if (iter != path.end()) {
        (*subNode)->visitPath(path, iter, visitor);
      }
    }
  }

  void findLocal(std::vector<NodePtrT>& output, std::string_view pattern) const
  {
    if (m_Nodes == nullptr) {
      return;
    }
    for (const auto& child : *m_Nodes) {
      if (pattern.size() > 1 && (pattern[0] == '*') &&
          ((pattern[1] == '/') || (pattern[1] == '\\')) && child->isDirectory()) {
        child->findLocal(output, pattern.substr(1));
      } else {
        const std::string_view remainder =
            wildcard::PartialMatch(child->nameView(), pattern);
        if (remainder.data() != nullptr) {
          if (remainder.empty() || remainder == "*") {
            output.push_back(child);
          }

          if (!remainder.empty() && child->isDirectory()) {
            child->findLocal(output, remainder);
          }
        }
      }
    }
  }

  PRIVATE : TreeFlags m_Flags;

  WeakPtrT m_Parent;
  WeakPtrT m_Self;

  StringT m_Name;
  NodeDataT m_Data;

  OffsetPtrT<NodeMapT> m_Nodes;
};

// bi::offset_ptr<T, int32_t, uint64_t> stores a uint64_t offset: 8 bytes on x86 and x64.
static_assert(sizeof(OffsetPtrT<void>) == 8, "OffsetPtrT must be 8 bytes on x86/x64");

template <typename NodeDataT>
void dumpTree(std::ostream& stream, const DirectoryTree<NodeDataT>& tree, int level = 0)
{
  stream << std::string(level, ' ') << tree.name() << " -> " << tree.data() << "\n";
  tree.forEachChild([&](const typename DirectoryTree<NodeDataT>::NodePtrT& child) {
    dumpTree<NodeDataT>(stream, *child, level + 1);
  });
}

}  // namespace usvfs::shared
