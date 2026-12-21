#include <atomic>

#include <gtest/gtest.h>
#include <spdlog/sinks/null_sink.h>
#include <spdlog/spdlog.h>

#include <detours_engine.h>
#include <windows_sane.h>

namespace usvfs
{
std::atomic<bool> g_HooksDisabled{false};
}  // namespace usvfs

namespace
{

// Use GetUserDefaultLCID: benign, side-effect-free, and forwarded from kernel32
// to kernelbase on both x64 and x86 (unlike kernel32!MulDiv on x86 WOW64).
using GetUserDefaultLCID_t = LCID(WINAPI*)();

GetUserDefaultLCID_t g_OrigGetUserDefaultLCID = ::GetUserDefaultLCID;
std::atomic<int> g_HookCallCount{0};

LCID WINAPI hook_GetUserDefaultLCID()
{
  g_HookCallCount.fetch_add(1, std::memory_order_relaxed);
  return g_OrigGetUserDefaultLCID() ^ 0x10000u;
}

class DetoursEngineTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    if (spdlog::get("usvfs") == nullptr) {
      spdlog::create<spdlog::sinks::null_sink_mt>("usvfs");
    }
    usvfs::g_HooksDisabled.store(false, std::memory_order_release);
    g_OrigGetUserDefaultLCID = ::GetUserDefaultLCID;
    g_HookCallCount.store(0, std::memory_order_relaxed);
  }

  void TearDown() override
  {
    usvfs::g_HooksDisabled.store(false, std::memory_order_release);
    g_OrigGetUserDefaultLCID = ::GetUserDefaultLCID;
  }

  usvfs::HookSpec makeTargetSpec()
  {
    usvfs::HookSpec spec{};
    spec.module       = usvfs::HookModule::KernelBaseOrKernel32;
    spec.functionName = "GetUserDefaultLCID";
    spec.hookProc     = reinterpret_cast<LPVOID>(&hook_GetUserDefaultLCID);
    spec.origPtr      = reinterpret_cast<LPVOID*>(&g_OrigGetUserDefaultLCID);
    spec.rawFallback  = reinterpret_cast<LPVOID>(&::GetUserDefaultLCID);
    spec.condition    = nullptr;
    return spec;
  }
};

}  // namespace

TEST_F(DetoursEngineTest, BatchInstallDetourAndRemove)
{
  const LCID realLcid = ::GetUserDefaultLCID();
  usvfs::DetoursEngine engine;
  const auto spec = makeTargetSpec();

  engine.beginBatch();
  ASSERT_TRUE(engine.install(spec));
  engine.endBatch();

  EXPECT_FALSE(usvfs::g_HooksDisabled.load(std::memory_order_acquire));
  EXPECT_NE(nullptr, engine.detour("GetUserDefaultLCID"));

  EXPECT_EQ(realLcid ^ 0x10000u, ::GetUserDefaultLCID());
  EXPECT_EQ(1, g_HookCallCount.load(std::memory_order_relaxed));

  ASSERT_TRUE(engine.remove("GetUserDefaultLCID"));
  EXPECT_EQ(nullptr, engine.detour("GetUserDefaultLCID"));

  EXPECT_EQ(realLcid, ::GetUserDefaultLCID());
  EXPECT_EQ(1, g_HookCallCount.load(std::memory_order_relaxed));
  EXPECT_EQ(reinterpret_cast<LPVOID>(&::GetUserDefaultLCID),
            reinterpret_cast<LPVOID>(g_OrigGetUserDefaultLCID));
}

TEST_F(DetoursEngineTest, RemoveAllAndSuspendForCrashDump)
{
  const LCID realLcid = ::GetUserDefaultLCID();
  usvfs::DetoursEngine engine;
  const auto spec = makeTargetSpec();

  engine.beginBatch();
  ASSERT_TRUE(engine.install(spec));
  engine.endBatch();

  ASSERT_NE(nullptr, engine.detour("GetUserDefaultLCID"));
  EXPECT_EQ(realLcid ^ 0x10000u, ::GetUserDefaultLCID());

  engine.suspendForCrashDump();
  EXPECT_TRUE(usvfs::g_HooksDisabled.load(std::memory_order_acquire));

  engine.removeAll();
  EXPECT_EQ(nullptr, engine.detour("GetUserDefaultLCID"));
  EXPECT_EQ(realLcid, ::GetUserDefaultLCID());
}
