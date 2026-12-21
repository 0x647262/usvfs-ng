#include <atomic>
#include <boost/interprocess/containers/string.hpp>
#include <boost/interprocess/shared_memory_object.hpp>
#include <boost/predef.h>
#include <gtest/gtest.h>
#include <logfmt.h>
#include <shared_memory.h>
#include <shmlogger.h>
#include <spdlog/sinks/stdout_sinks.h>
#include <unicode_case.h>
#include <wildcard.h>
#include <windows_sane.h>

#define PRIVATE public
#include <directory_tree.h>
#undef PRIVATE

#include <tree_container.h>

using namespace usvfs::shared;

using namespace boost::interprocess;

namespace
{

struct UniqueShmGuard
{
  std::string baseName;

  explicit UniqueShmGuard(const char* prefix = "treetest_shm")
  {
    static std::atomic<uint32_t> counter{0};
    baseName = std::string(prefix) + "_" + std::to_string(::GetCurrentProcessId()) +
               "_" + std::to_string(counter.fetch_add(1, std::memory_order_relaxed));
    cleanup();
  }

  ~UniqueShmGuard() { cleanup(); }

  const char* c_str() const noexcept { return baseName.c_str(); }
  operator const std::string&() const noexcept { return baseName; }

  void cleanup() const noexcept
  {
    shared_memory_object::remove(baseName.c_str());
    for (int i = 1; i <= 16; ++i) {
      const std::string grown = baseName + "_" + std::to_string(i);
      shared_memory_object::remove(grown.c_str());
    }
  }
};

}  // namespace

typedef DirectoryTree<int> TreeType;
typedef TreeContainer<TreeType> ContainerType;

typedef boost::container::scoped_allocator_adaptor<
    boost::interprocess::allocator<void, SegmentManagerT>>
    VoidAllocator;
typedef VoidAllocator::rebind<char>::other CharAllocator;
typedef basic_string<char, std::char_traits<char>, CharAllocator> SHMString;
typedef DirectoryTree<SHMString> ComplexTreeType;
typedef TreeContainer<ComplexTreeType> ComplexContainerType;

template <>
struct usvfs::shared::SHMDataCreator<int, int>
{
  static int create(int source, const VoidAllocatorT&) { return source; }
};

template <>
inline int usvfs::shared::createDataEmpty<int>(const typename VoidAllocatorT&)
{
  return 0;
}

template <>
inline void usvfs::shared::dataAssign<int>(int& destination, const int& source)
{
  destination = source;
}

template <>
inline SHMString
usvfs::shared::createDataEmpty<SHMString>(const typename VoidAllocatorT& allocator)
{
  return SHMString("", allocator);
}

template <>
inline void usvfs::shared::dataAssign<SHMString>(SHMString& destination,
                                                 const SHMString& source)
{
  destination.assign(source.c_str());
}

static std::shared_ptr<spdlog::logger> logger()
{
  std::shared_ptr<spdlog::logger> result = spdlog::get("test");
  if (result.get() == nullptr) {
    result = spdlog::stdout_logger_mt("test");
  }
  return result;
}

TEST(WildcardTest, MatchWildcard)
{
  EXPECT_TRUE(wildcard::Match(TEXT("abc"), TEXT("a*")));
  EXPECT_TRUE(wildcard::Match(TEXT("abc"), TEXT("a*c")));
  EXPECT_TRUE(wildcard::Match(TEXT("abc"), TEXT("a?c")));
  EXPECT_TRUE(wildcard::Match(TEXT("abc"), TEXT("abc")));
  EXPECT_TRUE(wildcard::Match(TEXT("abc"), TEXT("abc*")));

  EXPECT_TRUE(wildcard::Match("abc", "*.*"));
  EXPECT_TRUE(wildcard::Match("abc.def", "*"));
  EXPECT_TRUE(wildcard::Match(TEXT("abc"), TEXT("*.*")));
  EXPECT_TRUE(wildcard::Match(TEXT("abc.def"), TEXT("*")));

  EXPECT_NE(nullptr, wildcard::PartialMatch("abc", "*.*"));
  EXPECT_NE(nullptr, wildcard::PartialMatch("abc.def", "*"));
  EXPECT_EQ('\0', *wildcard::PartialMatch("abc", "*.*"));
  EXPECT_EQ('\0', *wildcard::PartialMatch("abc.def", "*"));

  EXPECT_FALSE(wildcard::Match(TEXT("abc"), TEXT("b*")));
}

TEST(WildcardTest, CaseInsensitiveAndEdgeCases)
{
  using namespace std::string_view_literals;

  // Case-insensitive ASCII matching
  EXPECT_TRUE(wildcard::Match("AbCdEf", "aBcDeF"));
  EXPECT_TRUE(wildcard::Match("SKYrim.ESM", "*.esm"));
  EXPECT_TRUE(wildcard::Match("Data\\Meshes.BSA", "*\\*.bsa"));
  EXPECT_TRUE(wildcard::Match(L"AbCdEf", L"a*f"));
  EXPECT_TRUE(wildcard::Match("TeSt.TxT"sv, "t?s?.t*t"sv));

  // Empty strings and null safety
  EXPECT_TRUE(wildcard::Match("", ""));
  EXPECT_TRUE(wildcard::Match("", "*"));
  EXPECT_FALSE(wildcard::Match("", "?"));
  EXPECT_FALSE(wildcard::Match("", "a"));
  EXPECT_FALSE(wildcard::Match(static_cast<LPCSTR>(nullptr), "*"));
  EXPECT_FALSE(wildcard::Match("abc", static_cast<LPCSTR>(nullptr)));
  EXPECT_EQ(nullptr, wildcard::PartialMatch(static_cast<LPCSTR>(nullptr), "*"));

  // Directory separator barrier for narrow matcher
  EXPECT_FALSE(wildcard::Match("dir\\file.txt", "*file.txt"));
  EXPECT_FALSE(wildcard::Match("dir/file.txt", "*file.txt"));
  EXPECT_FALSE(wildcard::Match("a\\b", "a?b"));
  EXPECT_TRUE(wildcard::Match("dir\\file.txt", "dir\\*"));

  // Leading dot stripping & trailing .* stripping (cmd.exe semantics)
  EXPECT_TRUE(wildcard::Match(".abc", "abc"));
  EXPECT_TRUE(wildcard::Match("abc", "ab*.*"));
  EXPECT_FALSE(wildcard::Match("abc", ".*"));

  // PartialMatch string_view overload
  auto rem = wildcard::PartialMatch("ab"sv, "ab*cd"sv);
  EXPECT_NE(nullptr, rem.data());
  EXPECT_EQ("cd"sv, rem);

  auto noMatch = wildcard::PartialMatch("xb"sv, "ab*"sv);
  EXPECT_EQ(nullptr, noMatch.data());
}

TEST(WildcardTest, PathologicalBacktracking)
{
  // Would hang or blow the call stack with the old recursive matcher.
  const std::string input = std::string(64, 'a') + 'b';
  const std::string pattern =
      "a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*c";
  EXPECT_FALSE(wildcard::Match(input.c_str(), pattern.c_str()));

  const std::string matchingPattern =
      "a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
  EXPECT_TRUE(wildcard::Match(input.c_str(), matchingPattern.c_str()));
  EXPECT_TRUE(wildcard::Match(input, matchingPattern));
}

TEST(WildcardTest, DosWildcardsAndNonAscii)
{
  // DOS_QM ('>'): matches 1 non-dot char, or 0 chars at '.' or end-of-string.
  EXPECT_TRUE(wildcard::Match("save_.ess", "save_>>>.ess"));
  EXPECT_TRUE(wildcard::Match("save_1.ess", "save_>>>.ess"));
  EXPECT_TRUE(wildcard::Match("save_12.ess", "save_>>>.ess"));
  EXPECT_TRUE(wildcard::Match("save_123.ess", "save_>>>.ess"));
  EXPECT_FALSE(wildcard::Match("save_1234.ess", "save_>>>.ess"));

  // DOS_DOT ('"') + DOS_STAR ('<'): Skyrim"< matches Skyrim, Skyrim.esm, Skyrim.bsa.
  EXPECT_TRUE(wildcard::Match("Skyrim", "Skyrim\"<"));
  EXPECT_TRUE(wildcard::Match("Skyrim.esm", "Skyrim\"<"));
  EXPECT_TRUE(wildcard::Match("Skyrim.bsa", "Skyrim\"<"));
  EXPECT_FALSE(wildcard::Match("SkyrimSE", "Skyrim\"<"));
  EXPECT_TRUE(wildcard::Match(L"Skyrim", L"Skyrim\"<"));
  EXPECT_TRUE(wildcard::Match(L"Skyrim.esm", L"Skyrim\"<"));

  // DOS_STAR ('<') across dots when next char is not a dot-stopper.
  EXPECT_TRUE(wildcard::Match("a.x.b", "a<b"));
  EXPECT_TRUE(wildcard::Match(L"a.x.b", L"a<b"));

  // Extensionless files with *" and <".
  EXPECT_TRUE(wildcard::Match("README", "*\""));
  EXPECT_TRUE(wildcard::Match("README", "<\""));
  EXPECT_FALSE(wildcard::Match("README.txt", "<\""));

  // Non-ASCII NTFS-consistent case folding (UTF-8 and UTF-16).
  EXPECT_TRUE(wildcard::Match(reinterpret_cast<const char*>(u8"\u00DCbung.esp"),
                              reinterpret_cast<const char*>(u8"\u00FCbung.esp")));
  EXPECT_TRUE(wildcard::Match(reinterpret_cast<const char*>(u8"\u00C9p\u00E9e.nif"),
                              reinterpret_cast<const char*>(u8"\u00E9p\u00E9e.nif")));
  EXPECT_TRUE(wildcard::Match(
      reinterpret_cast<const char*>(u8"\u041F\u0440\u0438\u0432\u0435\u0442.ltx"),
      reinterpret_cast<const char*>(u8"\u043F\u0440\u0438\u0432\u0435\u0442.ltx")));
  EXPECT_TRUE(wildcard::Match(L"\u00DCbung.esp", L"\u00FCbung.esp"));
  EXPECT_TRUE(wildcard::Match(L"\u00C9p\u00E9e.nif", L"\u00E9p\u00E9e.nif"));
  EXPECT_TRUE(wildcard::Match(L"\u041F\u0440\u0438\u0432\u0435\u0442.ltx",
                              L"\u043F\u0440\u0438\u0432\u0435\u0442.ltx"));

  // Polynomial time on pathological DOS_STAR pattern.
  const std::string input   = std::string(64, 'a') + 'b';
  const std::string badPat  = "a<a<a<a<a<a<a<a<a<a<a<a<a<a<a<a<a<a<a<a<c";
  EXPECT_FALSE(wildcard::Match(input, badPat));
}

TEST(DirectoryTreeTest, NonAsciiCaseInsensitiveLookup)
{
  UniqueShmGuard shm;
  ContainerType tree(shm, 64 * 1024);

  const std::string ubungUpper = reinterpret_cast<const char*>(u8"\u00DCbung.esp");
  const std::string ubungLower = reinterpret_cast<const char*>(u8"\u00FCbung.esp");
  const std::string epeeUpper  = reinterpret_cast<const char*>(u8"\u00C9p\u00E9e.nif");
  const std::string epeeLower  = reinterpret_cast<const char*>(u8"\u00E9p\u00E9e.nif");
  const std::string privUpper =
      reinterpret_cast<const char*>(u8"\u041F\u0440\u0438\u0432\u0435\u0442.ltx");
  const std::string privLower =
      reinterpret_cast<const char*>(u8"\u043F\u0440\u0438\u0432\u0435\u0442.ltx");

  ASSERT_NE(nullptr, tree.addFile(std::string(R"(C:\mods\)") + ubungUpper, 1, 0, true));
  ASSERT_NE(nullptr, tree.addFile(std::string(R"(C:\mods\)") + epeeUpper, 2, 0, true));
  ASSERT_NE(nullptr, tree.addFile(std::string(R"(C:\mods\)") + privUpper, 3, 0, true));

  auto dir = tree->findNode(std::string_view(R"(C:\mods)"));
  ASSERT_NE(nullptr, dir.get());
  ASSERT_NE(nullptr, dir->node(ubungLower).get());
  ASSERT_NE(nullptr, dir->node(epeeLower).get());
  ASSERT_NE(nullptr, dir->node(privLower).get());
  EXPECT_EQ(1, dir->node(ubungLower)->data());
  EXPECT_EQ(2, dir->node(epeeLower)->data());
  EXPECT_EQ(3, dir->node(privLower)->data());

  // Full-path DirectoryTree::find with DOS wildcards (<, >, ").
  ASSERT_NE(nullptr, tree.addFile(R"(C:\mods\save_1.ess)", 10, 0, true));
  ASSERT_NE(nullptr, tree.addFile(R"(C:\mods\save_12.ess)", 11, 0, true));
  ASSERT_NE(nullptr, tree.addFile(R"(C:\mods\Skyrim)", 12, 0, true));
  const auto dosQmHits = tree->find(R"(C:\mods\save_>>>.ess)");
  EXPECT_EQ(2u, dosQmHits.size());
  const auto dosDotHits = tree->find(R"(C:\mods\Skyrim"<)");
  EXPECT_EQ(1u, dosDotHits.size());
}

TEST(LogfmtTest, FormattingSanitizationAndHookPassthrough)
{
  std::string out;
  usvfs::log::appendLogfmtValue(out, "simple_path/a-1.esp:2");
  EXPECT_EQ("simple_path/a-1.esp:2", out);

  out.clear();
  usvfs::log::appendLogfmtValue(out, "C:\\a \"b\"\nc\\d");
  EXPECT_EQ("\"C:\\\\a \\\"b\\\"\\nc\\\\d\"", out);

  out.clear();
  usvfs::log::appendLogfmtKey(out, "*FileHandle");
  EXPECT_EQ("FileHandle", out);

  out.clear();
  usvfs::log::appendLogfmtKey(out, "rerouter.fileName()");
  EXPECT_EQ("rerouter.fileName", out);

  out.clear();
  usvfs::log::appendLogfmtField(out, "*FileHandle", "0x40");
  EXPECT_EQ("FileHandle=0x40", out);

  // formatLogfmtLine: regular msg= vs structured hook= passthrough.
  spdlog::details::log_msg msg(spdlog::string_view_t("usvfs"), spdlog::level::info,
                               "hello world");
  std::string line;
  usvfs::log::formatLogfmtLine(msg, "hello world", line);
  EXPECT_NE(line.find("level=info"), std::string::npos);
  EXPECT_NE(line.find("logger=usvfs"), std::string::npos);
  EXPECT_NE(line.find("msg=\"hello world\""), std::string::npos);

  spdlog::details::log_msg hookMsg(spdlog::string_view_t("hooks"),
                                   spdlog::level::debug,
                                   "hook=NtCreateFile FileHandle=0x40");
  usvfs::log::formatLogfmtLine(hookMsg, "hook=NtCreateFile FileHandle=0x40", line);
  EXPECT_NE(line.find("hook=NtCreateFile FileHandle=0x40"), std::string::npos);
  EXPECT_EQ(line.find("msg="), std::string::npos);

  // Non-"hooks" logger must NOT treat payload starting with "hook=" as raw fields.
  spdlog::details::log_msg nonHookMsg(spdlog::string_view_t("usvfs"),
                                      spdlog::level::info, "hook=literal value");
  usvfs::log::formatLogfmtLine(nonHookMsg, "hook=literal value", line);
  EXPECT_NE(line.find("msg=\"hook=literal value\""), std::string::npos);

  // truncateLogfmtLine closes open quotes safely without splitting escapes or UTF-8.
  char buf[24]{};
  const size_t n = usvfs::log::truncateLogfmtLine(
      "level=info msg=\"a very long quoted value\"", sizeof(buf), buf);
  ASSERT_EQ(sizeof(buf), n);
  EXPECT_EQ('"', buf[n - 1]);

  // Truncation right after second byte of '\\' must NOT turn '\\' into '\"'.
  char bsBuf[16]{};
  const size_t bs1 = usvfs::log::truncateLogfmtLine("msg=\"C:\\\\a\"", 9, bsBuf);
  EXPECT_EQ("msg=\"C:\"", std::string(bsBuf, bs1));
  const size_t bs2 = usvfs::log::truncateLogfmtLine("msg=\"C:\\\\a\"", 10, bsBuf);
  EXPECT_EQ("msg=\"C:\\\\\"", std::string(bsBuf, bs2));

  // Truncation mid-\xHH escape must drop incomplete \x sequence before closing quote.
  const size_t hx = usvfs::log::truncateLogfmtLine("msg=\"a\\x01b\"", 9, bsBuf);
  EXPECT_EQ("msg=\"a\"", std::string(bsBuf, hx));

  // Truncation right on the opening quote drops the dangling quote cleanly.
  const size_t oq = usvfs::log::truncateLogfmtLine("msg=\"abc\"", 5, bsBuf);
  EXPECT_EQ("msg=", std::string(bsBuf, oq));
}

TEST(DirectoryTreeTest, SimpleTreeInit)
{
  UniqueShmGuard shm;
  EXPECT_NO_THROW({
    ContainerType tree(shm, 4096);
    TreeType::NodePtrT p = tree.addFile(R"(C:\temp\test.txt)", 42, false);
    EXPECT_NE(TreeType::NodePtrT(), p);
  });
}

TEST(DirectoryTreeTest, FindNode)
{
  UniqueShmGuard shm;
  ContainerType tree(shm, 64 * 1024);
  EXPECT_NE(nullptr, tree.addFile(R"(C:\temp\bla)", 0x42, 0, false));

  EXPECT_NE(nullptr, tree->findNode(R"(C:\temp)").get());
  EXPECT_EQ(nullptr, tree->findNode(R"(C:\temp\bla\blubb)").get());
}

struct TestVisitor
{
  TreeType::NodePtrT lastNode;
  bool flag40{false};

  void operator()(const TreeType::NodePtrT& node)
  {
    lastNode = node;
    flag40   = node->hasFlag(0x40);
    logger()->debug("{0} - {1}", lastNode->name(), flag40);
    // BOOST_LOG_SEV(globalLogger::get(), LogLevel::Debug) << lastNode->name() << " - "
    // << flag40;
  }
};

TEST(DirectoryTreeTest, VisitPath)
{
  UniqueShmGuard shm;
  ContainerType tree(shm, 64 * 1024);
  EXPECT_NE(nullptr, tree.addFile(R"(C:\temp\bla)", 1, 0x40, false));

  TestVisitor visitor;

  tree->visitPath(R"(C:\temp\bla\blubb)",
                  TreeType::VisitorFunction([&](const TreeType::NodePtrT& node) {
                    visitor(node);
                  }));
  EXPECT_TRUE(visitor.flag40);
  EXPECT_EQ("bla", visitor.lastNode->name());
}

TEST(DirectoryTreeTest, WildCardFind)
{
  UniqueShmGuard shm;
  EXPECT_NO_THROW({
    ContainerType tree(shm, 64 * 1024);

    EXPECT_NE(nullptr, tree.addFile(R"(C:\temp)", 1, FLAG_DIRECTORY, false));
    EXPECT_NE(nullptr, tree.addFile(R"(C:\temp\abc)", 1, 0, false));
    EXPECT_NE(nullptr, tree.addFile(R"(C:\temp\abd)", 2, 0, false));
    EXPECT_NE(nullptr, tree.addFile(R"(C:\temp\ace)", 3, 0, false));

    EXPECT_EQ(3, tree->find(R"(C:\temp\*)").size());
    EXPECT_NE(nullptr, tree->node("C:"));
    EXPECT_EQ(1, tree->node("C:")->find("*").size());
    EXPECT_NE(nullptr, tree->node("C:")->node("temp"));
    EXPECT_EQ(3, tree->node("C:")->node("temp")->find("*").size());  // alternative
    // search on the top-level
    EXPECT_EQ(1, tree->find("*").size());
    // * should work
    EXPECT_EQ(2, tree->find(R"(C:\temp\ab*)").size());
    // * does not match directory separators
    EXPECT_EQ(0, tree->find("*ab*").size());
    // matches only the directory itself
    EXPECT_EQ(1, tree->find(R"(C:\temp*)").size());
  });
}

TEST(DirectoryTreeTest, SHMAllocation)
{
  UniqueShmGuard shm;
  EXPECT_NO_THROW({
    ContainerType create(shm, 64 * 1024);

    {  // creation
      create.addFile(R"(C:\temp\abc)", 1, false);
      create.addFile(R"(C:\temp\abd)", 2, false);
      create.addFile(R"(C:\temp\ace)", 3, false);
    }

    {  // access
      ContainerType access(shm, 64 * 1024);
      EXPECT_NE(nullptr, access.get());
      std::vector<TreeType::NodePtrT> res = access->find(R"(C:\temp\*)");
      EXPECT_EQ(3, res.size());  // matches the three files
      EXPECT_EQ(access->m_Self.lock().get(), access->node("C:")->parent().get());
    }
  });
}

TEST(DirectoryTreeTest, SHMAllocationError)
{
  UniqueShmGuard shm;
  EXPECT_NO_THROW({
    try {
      ContainerType tree(shm, 4096);
      int c = 0;
      for (char i = 'a'; i <= 'z'; ++i) {
        for (char j = 'a'; j <= 'z'; ++j) {
          std::string name = std::string(R"(C:\temp\)") + i + j;
          tree.addFile(name, ++c, false);
        }
      }

      EXPECT_EQ(1, tree->node("C:")->node("temp")->node("aa", MissingThrow)->data());
      EXPECT_EQ(26, tree->node("C:")->node("temp")->node("az", MissingThrow)->data());
    } catch (const std::exception& e) {
      logger()->error("{0}", e.what());
      // BOOST_LOG_SEV(globalLogger::get(), LogLevel::Error) << e.what();
      throw;
    }
  });
}

TEST(DirectoryTreeTest, SHMAllocationErrorComplex)
{
  UniqueShmGuard shm;
  EXPECT_NO_THROW({
    try {
      ComplexContainerType tree(shm, 4096);
      SHMString str = tree.create("gaga");
      for (char i = 'a'; i <= 'z'; ++i) {
        for (char j = 'a'; j <= 'z'; ++j) {
          std::string name = std::string(R"(C:\temp\)") + i + j;
          tree.addFile(name, str, false);
        }
      }
      EXPECT_STREQ(
          str.c_str(),
          tree->node("C:")->node("temp")->node("aa", MissingThrow)->data().c_str());
      EXPECT_STREQ(
          str.c_str(),
          tree->node("C:")->node("temp")->node("az", MissingThrow)->data().c_str());
    } catch (const std::exception& e) {
      logger()->error("{}", e.what());
      throw;
    }
  });
}

TEST(DirectoryTreeTest, LazyLeafNodeMapAndNoDuplicateKey)
{
  UniqueShmGuard shm;
  ContainerType tree(shm, 64 * 1024);

  auto leaf = tree.addFile(R"(C:\temp\dir\leaf.txt)", 7, 0, true);
  ASSERT_NE(nullptr, leaf.get());
  EXPECT_FALSE(leaf->hasChildren());
  EXPECT_EQ(nullptr, leaf->m_Nodes.get());
  EXPECT_EQ(0u, leaf->numNodes());

  auto dir = tree->findNode(std::string_view(R"(C:\temp\dir)"));
  ASSERT_NE(nullptr, dir.get());
  EXPECT_TRUE(dir->hasChildren());
  EXPECT_NE(nullptr, dir->m_Nodes.get());
  EXPECT_EQ(1u, dir->numNodes());

  // Case-insensitive lookup via single-copy NodeNameKey extractor.
  EXPECT_EQ(7, dir->node("LEAF.TXT")->data());
  EXPECT_TRUE(dir->exists("Leaf.Txt"));
}

TEST(DirectoryTreeTest, InternedPrefixesSurviveSHMGrowth)
{
  UniqueShmGuard shm;
  ContainerType tree(shm, 4096);

  const uint32_t p0 = tree.internPrefix(R"(C:\Mods\ModA\textures\)");
  const uint32_t p1 = tree.internPrefix(R"(C:\Mods\ModB\meshes\)");
  const uint32_t p0Dup = tree.internPrefix(R"(C:\Mods\ModA\textures\)");
  EXPECT_EQ(p0, p0Dup);
  EXPECT_NE(p0, p1);
  EXPECT_EQ(2u, tree.prefixCount());

  // Force multiple SHM doublings while interning additional prefixes and nodes.
  std::vector<std::string> expected;
  expected.emplace_back(R"(C:\Mods\ModA\textures\)");
  expected.emplace_back(R"(C:\Mods\ModB\meshes\)");

  const uint64_t initialGen = tree.generation();
  for (int i = 0; i < 200; ++i) {
    std::string pref = R"(C:\Mods\LongModName_)" + std::to_string(i) + R"(\data\)";
    uint32_t idx     = tree.internPrefix(pref);
    EXPECT_EQ(static_cast<uint32_t>(expected.size()), idx);
    expected.push_back(std::move(pref));
    tree.addFile(std::string(R"(C:\game\data\file_)") + std::to_string(i) + ".esp",
                 static_cast<int>(idx), 0, true);
  }
  EXPECT_GT(tree.generation(), initialGen);
  EXPECT_EQ(expected.size(), tree.prefixCount());

  for (size_t i = 0; i < expected.size(); ++i) {
    EXPECT_EQ(expected[i], tree.prefixAt(static_cast<uint32_t>(i)));
  }
}

TEST(ShmLogChannelTest, RingOverflowEmitsLogfmtDropNotice)
{
  UniqueShmGuard shm("shmlog_overflow");
  usvfs::detail::ShmLogChannel channel;
  channel.create(shm.baseName);

  constexpr size_t kCap   = usvfs::detail::ShmLogRingBuffer::kCapacity;
  constexpr size_t kExtra = 6;
  for (size_t i = 0; i < kCap + kExtra; ++i) {
    const std::string line =
        "level=info logger=usvfs msg=\"entry_" + std::to_string(i) + "\"";
    ASSERT_TRUE(channel.push(line.data(), line.size()));
  }

  std::vector<std::string> popped;
  char buf[usvfs::detail::ShmLogRingBuffer::kSlotSize]{};
  while (channel.tryPop(buf, sizeof(buf))) {
    popped.emplace_back(buf);
  }

  ASSERT_FALSE(popped.empty());
  EXPECT_EQ("level=warn logger=usvfs msg=\"debug messages dropped\" dropped=6",
            popped.front());
  EXPECT_EQ(kCap + 1, popped.size());
  EXPECT_EQ("level=info logger=usvfs msg=\"entry_" + std::to_string(kExtra) + "\"",
            popped[1]);
  EXPECT_EQ("level=info logger=usvfs msg=\"entry_" +
                std::to_string(kCap + kExtra - 1) + "\"",
            popped.back());
}

TEST(ShmLogChannelTest, LongMessageTruncatedSafelyToSlotBoundary)
{
  UniqueShmGuard shm("shmlog_trunc");
  usvfs::detail::ShmLogChannel channel;
  channel.create(shm.baseName);

  std::string raw = "level=info logger=usvfs msg=\"";
  while (raw.size() < 640) {
    raw += "C:\\\\mods\\\\\xC3\xA9_path\\\\";
  }
  raw += '"';

  char truncated[sizeof(usvfs::detail::ShmLogSlot::data)]{};
  const size_t n =
      usvfs::log::truncateLogfmtLine(raw, sizeof(truncated), truncated);
  ASSERT_LE(n, sizeof(usvfs::detail::ShmLogSlot::data));
  ASSERT_TRUE(channel.push(truncated, n));

  char out[usvfs::detail::ShmLogRingBuffer::kSlotSize]{};
  ASSERT_TRUE(channel.tryPop(out, sizeof(out)));
  const std::string popped(out);
  EXPECT_LE(popped.size(), sizeof(usvfs::detail::ShmLogSlot::data));
  ASSERT_FALSE(popped.empty());
  EXPECT_EQ('"', popped.back());

  // Verify quotes remain balanced and closing quote is not escaped.
  int unescapedQuotes = 0;
  int backslashes     = 0;
  for (char ch : popped) {
    if (ch == '\\') {
      ++backslashes;
      continue;
    }
    if (ch == '"' && (backslashes % 2) == 0) {
      ++unescapedQuotes;
    }
    backslashes = 0;
  }
  EXPECT_EQ(2, unescapedQuotes);
}

int main(int argc, char** argv)
{
  auto logger = spdlog::stdout_logger_mt("usvfs");
  logger->set_level(spdlog::level::warn);
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
