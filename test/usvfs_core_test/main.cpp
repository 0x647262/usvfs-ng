#include <gtest/gtest.h>

#include <string>
#include <unordered_map>

#include <vfs_path_policy.h>
#include <vfs_resolver.h>

namespace uc = usvfs::core;

namespace
{

struct FakeStore
{
  std::unordered_map<std::string, std::pair<std::string, bool>> entries;
  uc::CreateTargetResult createTarget;
  mutable int lookupCallCount{0};
  mutable int createTargetCallCount{0};

  uc::StoreLookupResult lookup(std::string_view utf8Path) const
  {
    ++lookupCallCount;
    auto it = entries.find(std::string(utf8Path));
    if (it == entries.end()) {
      return {};
    }
    uc::StoreLookupResult r;
    r.found          = true;
    r.linkTargetUtf8 = it->second.first;
    r.isDirectory    = it->second.second;
    if (it->second.first.empty() && it->second.second) {
      r.virtualPathUtf8 = it->first;
    }
    return r;
  }

  uc::CreateTargetResult findDeepestCreateTarget(std::string_view) const
  {
    ++createTargetCallCount;
    return createTarget;
  }
};

struct FakeDeleteState
{
  std::unordered_map<std::wstring, std::wstring> deleted;

  std::wstring lookup(const std::wstring& realPath) const
  {
    auto it = deleted.find(realPath);
    return it != deleted.end() ? it->second : std::wstring{};
  }
};

struct FakeHostFS
{
  std::unordered_map<std::wstring, std::pair<unsigned long, unsigned long>> attrs;
  mutable int attrCallCount{0};

  unsigned long realFileAttributes(const wchar_t* path,
                                   unsigned long& outLastError) const
  {
    ++attrCallCount;
    auto it = attrs.find(path);
    if (it == attrs.end()) {
      outLastError = uc::kErrorFileNotFound;
      return uc::kInvalidFileAttributes;
    }
    outLastError = it->second.second;
    return it->second.first;
  }
};

}  // namespace

TEST(VfsPathPolicyTest, InterestingPathFiltersDevicesAndHid)
{
  EXPECT_FALSE(uc::interestingPath(static_cast<const wchar_t*>(nullptr)));
  EXPECT_FALSE(uc::interestingPath(L""));
  EXPECT_FALSE(uc::interestingPath(LR"(\\.\pipe\test)"));
  EXPECT_TRUE(uc::interestingPath(LR"(\\.\C:\foo.txt)"));
  EXPECT_FALSE(uc::interestingPath(L"hid#vid_1234"));
  EXPECT_TRUE(uc::interestingPath(LR"(C:\game\data\foo.esp)"));
}

TEST(VfsPathPolicyTest, StripNtPrefixIsBoundsSafe)
{
  EXPECT_EQ(uc::stripNtPrefix(L""), L"");
  EXPECT_EQ(uc::stripNtPrefix(L"C:"), L"C:");
  EXPECT_EQ(uc::stripNtPrefix(L"\\??"), L"\\??");
  EXPECT_EQ(uc::stripNtPrefix(LR"(\??\C:\test)"), LR"(C:\test)");
  EXPECT_EQ(uc::stripNtPrefix(LR"(\\?\C:\test)"), LR"(C:\test)");
  EXPECT_EQ(uc::stripNtPrefix(LR"(C:\test)"), LR"(C:\test)");
}

TEST(VfsPathPolicyTest, CanonicalizeLexicalNormalizesDotSegments)
{
  EXPECT_EQ(uc::canonicalizeLexical(LR"(\??\C:\game\data\.\sub\..\mod.esp)"),
            LR"(C:\game\data\mod.esp)");
  EXPECT_EQ(uc::canonicalizeLexical(LR"(C:/game//data/dir/)"), LR"(C:\game\data\dir\)");
}

TEST(VfsPathPolicyTest, EnsureNtPrefixHandlesDriveExtendedAndUnc)
{
  EXPECT_EQ(uc::ensureNtPrefix(LR"(C:\game\foo.esp)"), LR"(\??\C:\game\foo.esp)");
  EXPECT_EQ(uc::ensureNtPrefix(LR"(C:/game/foo.esp)"), LR"(\??\C:\game\foo.esp)");
  EXPECT_EQ(uc::ensureNtPrefix(LR"(\??\C:\game\foo.esp)"), LR"(\??\C:\game\foo.esp)");
  EXPECT_EQ(uc::ensureNtPrefix(LR"(\\?\C:\game\foo.esp)"), LR"(\??\C:\game\foo.esp)");
  EXPECT_EQ(uc::ensureNtPrefix(LR"(\\server\share\dir\file.txt)"),
            LR"(\??\UNC\server\share\dir\file.txt)");
  EXPECT_EQ(uc::ensureNtPrefix(LR"(\\?\UNC\server\share\dir\file.txt)"),
            LR"(\??\UNC\server\share\dir\file.txt)");
}

TEST(VfsPathPolicyTest, Utf16Utf8RoundTripsBmpAndSurrogatePairs)
{
  // BMP 2-byte (é), BMP 3-byte (中), 4-byte emoji (😀), 4-byte CJK Ext B (𠀀).
  const std::wstring sample = L"C:\\caf\u00E9\\\u4E2D\\\U0001F600\\\U00020000";
  uc::Utf8PathBuffer buf;
  const std::string_view u8 = buf.assign(sample);
  EXPECT_EQ(u8, "C:\\caf\xC3\xA9\\\xE4\xB8\xAD\\\xF0\x9F\x98\x80\\\xF0\xA0\x80\x80");
  EXPECT_EQ(uc::utf8ToUtf16(u8), sample);
}

TEST(VfsPathPolicyTest, CanonicalizeLexicalHandlesMoreThan64Segments)
{
  std::wstring deep = L"C:\\";
  for (int i = 0; i < 80; ++i) {
    deep += L"d\\";
  }
  deep += L"..\\leaf.txt";

  std::wstring expected = L"C:\\";
  for (int i = 0; i < 79; ++i) {
    expected += L"d\\";
  }
  expected += L"leaf.txt";

  EXPECT_EQ(uc::canonicalizeLexical(deep), expected);

  std::wstring collapse = L"C:\\";
  for (int i = 0; i < 80; ++i) {
    collapse += L"d\\";
  }
  for (int i = 0; i < 80; ++i) {
    collapse += L"..\\";
  }
  EXPECT_EQ(uc::canonicalizeLexical(collapse), L"C:\\");
}

TEST(VfsPathPolicyTest, AsciiICompareMatchesCaseInsensitively)
{
  EXPECT_EQ(uc::asciiICompare("Textures", "TEXTURES"), 0);
  EXPECT_LT(uc::asciiICompare("alpha", "Beta"), 0);
  EXPECT_GT(uc::asciiICompare("meshes_long", "meshes"), 0);
}

TEST(VfsPathPolicyTest, Utf8PathBufferAsciiAndLongPaths)
{
  uc::Utf8PathBuffer buf;
  EXPECT_EQ(buf.assign(LR"(C:\Games\Skyrim\Data\plugin.esp)"),
            R"(C:\Games\Skyrim\Data\plugin.esp)");

  std::wstring longPath(700, L'a');
  EXPECT_EQ(buf.assign(longPath).size(), 700u);
}

TEST(VfsResolverTest, ResolveExistingPrefersDeleteTrackerOverTree)
{
  FakeStore store;
  store.entries[R"(C:\game\data\a.txt)"] = {R"(C:\mods\m1\a.txt)", false};

  FakeDeleteState deletes;
  deletes.deleted[LR"(C:\game\data\a.txt)"] = LR"(C:\mods\deleted\a.txt)";

  uc::VfsResolver resolver(store, deletes);
  auto dec = resolver.resolveExisting(LR"(C:\game\data\a.txt)",
                                      LR"(C:\game\data\a.txt)");
  EXPECT_EQ(dec.action, uc::RerouteAction::Rerouted);
  EXPECT_TRUE(dec.wasRerouted);
  EXPECT_TRUE(dec.newReroute);
  EXPECT_EQ(dec.targetPath, LR"(C:\mods\deleted\a.txt)");
  EXPECT_EQ(store.lookupCallCount, 0);
}

TEST(VfsResolverTest, ResolveCreateNewUsesDeepestCreateTarget)
{
  FakeStore store;
  store.createTarget.found      = true;
  store.createTarget.basePath   = LR"(C:\game\data)";
  store.createTarget.targetPath = LR"(C:\overwrite)";

  FakeDeleteState deletes;
  uc::VfsResolver resolver(store, deletes);
  auto dec = resolver.resolveCreateNew(LR"(C:\game\data\logs\new.log)",
                                       LR"(C:\game\data\logs\new.log)");
  EXPECT_TRUE(dec.wasRerouted);
  EXPECT_TRUE(dec.newReroute);
  EXPECT_EQ(dec.targetPath, LR"(C:\overwrite\logs\new.log)");
}

TEST(CreateDispositionPlannerTest, FileOpenFastPathSkipsHostStatsAndCreateTargets)
{
  FakeStore store;
  store.entries[R"(C:\game\data\skyrim.esm)"] = {R"(C:\mods\base\skyrim.esm)", false};
  FakeDeleteState deletes;
  FakeHostFS hostFs;

  uc::CreateDispositionPlanner planner(store, deletes, hostFs);
  auto dec = planner.planCreate(LR"(C:\game\data\skyrim.esm)",
                                LR"(C:\game\data\skyrim.esm)",
                                uc::CreateDispositionKind::OpenExisting, 0,
                                uc::kInvalidFileAttributes);

  EXPECT_EQ(dec.action, uc::RerouteAction::Rerouted);
  EXPECT_EQ(dec.targetPath, LR"(C:\mods\base\skyrim.esm)");
  EXPECT_EQ(store.lookupCallCount, 1);
  EXPECT_EQ(store.createTargetCallCount, 0);
  EXPECT_EQ(hostFs.attrCallCount, 0);
}

TEST(CreateDispositionPlannerTest, CreateNewFailsWhenFileExists)
{
  FakeStore store;
  FakeDeleteState deletes;
  FakeHostFS hostFs;

  uc::CreateDispositionPlanner planner(store, deletes, hostFs);
  auto dec = planner.planCreate(LR"(C:\game\data\exists.txt)",
                                LR"(C:\game\data\exists.txt)",
                                uc::CreateDispositionKind::CreateNew,
                                uc::kGenericWrite, 0);

  EXPECT_EQ(dec.action, uc::RerouteAction::GuaranteedFailure);
  EXPECT_EQ(dec.errorOverride, uc::kErrorFileExists);
}

TEST(CreateDispositionPlannerTest, TruncateExistingRequiresWriteAccess)
{
  FakeStore store;
  FakeDeleteState deletes;
  FakeHostFS hostFs;

  uc::CreateDispositionPlanner planner(store, deletes, hostFs);
  auto dec = planner.planCreate(LR"(C:\game\data\file.txt)",
                                LR"(C:\game\data\file.txt)",
                                uc::CreateDispositionKind::TruncateExisting, 0, 0);

  EXPECT_EQ(dec.action, uc::RerouteAction::GuaranteedFailure);
  EXPECT_EQ(dec.errorOverride, uc::kErrorInvalidParameter);
}

TEST(CreateDispositionPlannerTest, TruncateExistingOnMissingFileDoesNotCreateFile)
{
  FakeStore store;
  FakeDeleteState deletes;
  FakeHostFS hostFs;

  uc::CreateDispositionPlanner planner(store, deletes, hostFs);
  auto dec = planner.planCreate(LR"(C:\game\data\new.txt)",
                                LR"(C:\game\data\new.txt)",
                                uc::CreateDispositionKind::TruncateExisting,
                                uc::kGenericWrite, uc::kInvalidFileAttributes);

  EXPECT_EQ(dec.effectiveDisposition, uc::CreateDispositionKind::TruncateExisting);
  EXPECT_FALSE(dec.directlyAvailable);
  EXPECT_EQ(dec.action, uc::RerouteAction::Passthrough);
}

TEST(VfsResolverTest, ResolveExistingSupportsResolvedTargetOverrideWithoutUtf8)
{
  struct OverrideOnlyStore
  {
    uc::StoreLookupResult lookup(std::string_view utf8Path) const
    {
      uc::StoreLookupResult r;
      if (uc::asciiIEquals(utf8Path, R"(C:\np.exe)")) {
        r.found                  = true;
        r.isDirectory            = false;
        r.resolvedTargetOverride = LR"(C:\windows\notepad.exe)";
      }
      return r;
    }

    uc::CreateTargetResult findDeepestCreateTarget(std::string_view) const
    {
      return {};
    }
  };

  OverrideOnlyStore store;
  FakeDeleteState deletes;
  uc::VfsResolver resolver(store, deletes);

  auto dec = resolver.resolveExisting(LR"(C:/np.exe)", LR"(C:\np.exe)");
  EXPECT_EQ(dec.action, uc::RerouteAction::Rerouted);
  EXPECT_TRUE(dec.wasRerouted);
  EXPECT_EQ(dec.targetPath, LR"(C:\windows\notepad.exe)");
}

TEST(VfsPathPolicyTest, CanonicalizeLexicalCollapsesDoubleBackslashes)
{
  EXPECT_TRUE(uc::needsLexicalCanonicalize(LR"(C:\game\\data\\foo.esp)"));
  EXPECT_EQ(uc::canonicalizeLexical(LR"(C:\game\\data\\foo.esp)"),
            LR"(C:\game\data\foo.esp)");
  EXPECT_FALSE(uc::needsLexicalCanonicalize(LR"(\\server\share\dir\file.txt)"));
}

TEST(VfsPathPolicyTest, TrailingSpacesAndDotsStrippedOnlyForNonVerbatimPaths)
{
  EXPECT_TRUE(uc::needsLexicalCanonicalize(LR"(C:\game\data \foo. )"));
  EXPECT_EQ(uc::canonicalizeLexical(LR"(C:\game\data \foo. )"),
            LR"(C:\game\data\foo)");
  EXPECT_EQ(uc::canonicalizeLexical(LR"(C:\game\bar..\sub...\leaf.)"),
            LR"(C:\game\bar\sub\leaf)");

  // Verbatim \\?\ and \??\ paths preserve trailing spaces and dots.
  EXPECT_FALSE(uc::needsLexicalCanonicalize(LR"(\\?\C:\game\data \foo. )"));
  EXPECT_EQ(uc::canonicalizeLexical(LR"(\\?\C:\game\data \foo. )"),
            LR"(C:\game\data \foo. )");
  EXPECT_EQ(uc::canonicalizeLexical(LR"(\??\C:\game\bar..\leaf.)"),
            LR"(C:\game\bar..\leaf.)");
}

TEST(VfsPathPolicyTest, ExtractCommandLineTokenHandlesQuotedUnquotedAndEdgeCases)
{
  {
    const auto t = uc::extractCommandLineToken(L"");
    EXPECT_EQ(0u, t.tokenLength);
    EXPECT_FALSE(t.wasQuoted);
    EXPECT_FALSE(t.unterminatedQuote);
  }
  {
    const auto t = uc::extractCommandLineToken(L"   \t  ");
    EXPECT_EQ(0u, t.tokenLength);
    EXPECT_FALSE(t.wasQuoted);
  }
  {
    const std::wstring_view cmd = LR"("C:\Program Files\Game\app.exe" -arg1 "val")";
    const auto t                = uc::extractCommandLineToken(cmd);
    EXPECT_TRUE(t.wasQuoted);
    EXPECT_FALSE(t.unterminatedQuote);
    EXPECT_EQ(cmd.substr(t.tokenStart, t.tokenLength),
              LR"(C:\Program Files\Game\app.exe)");
    EXPECT_EQ(cmd.substr(t.endIndex), LR"( -arg1 "val")");
  }
  {
    const std::wstring_view cmd = LR"(  "C:\Games\app\"1.exe" --flag)";
    const auto t                = uc::extractCommandLineToken(cmd);
    EXPECT_TRUE(t.wasQuoted);
    EXPECT_FALSE(t.unterminatedQuote);
    EXPECT_EQ(cmd.substr(t.tokenStart, t.tokenLength), LR"(C:\Games\app\"1.exe)");
    EXPECT_EQ(cmd.substr(t.endIndex), LR"( --flag)");
  }
  {
    const std::wstring_view cmd = LR"("C:\Games\unterminated.exe --flag)";
    const auto t                = uc::extractCommandLineToken(cmd);
    EXPECT_TRUE(t.wasQuoted);
    EXPECT_TRUE(t.unterminatedQuote);
    EXPECT_EQ(cmd.substr(t.tokenStart, t.tokenLength),
              LR"(C:\Games\unterminated.exe --flag)");
    EXPECT_EQ(cmd.size(), t.endIndex);
  }
  {
    const std::wstring_view cmd = LR"(  C:\Games\app.exe -windowed)";
    const auto t                = uc::extractCommandLineToken(cmd);
    EXPECT_FALSE(t.wasQuoted);
    EXPECT_FALSE(t.unterminatedQuote);
    EXPECT_EQ(cmd.substr(t.tokenStart, t.tokenLength), LR"(C:\Games\app.exe)");
    EXPECT_EQ(cmd.substr(t.endIndex), LR"( -windowed)");
  }
}
