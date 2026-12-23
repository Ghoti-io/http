/**
 * @file
 *
 * The rate window and the stall clock a transfer is held to
 * (src/http/rate.c), by themselves; the WebSocket session's tests hold the same
 * arithmetic through its clocks.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http/rate.h>

#include <cstdint>

namespace {

// 10,000 ms windows with a floor of 100 bytes a second: 1,000 bytes a window.
constexpr uint32_t kWindow = 10000;
constexpr uint32_t kFloor = 100;

TEST(Rate, AddSaturates) {
  EXPECT_EQ(ghttp_rate_add_sat(1, 2), 3u);
  EXPECT_EQ(ghttp_rate_add_sat(UINT64_MAX, 1), UINT64_MAX);
  EXPECT_EQ(ghttp_rate_add_sat(UINT64_MAX - 5, 5), UINT64_MAX);
}

TEST(Rate, AStartedTransferIsOwedProgressFromNowAndItsFirstWindowOpensAtTheGraceEnd) {
  GHTTP_Rate r{};
  ghttp_rate_start(&r, 1000, 5000);
  EXPECT_EQ(ghttp_rate_stall_at(&r, 30000), 31000u);
  EXPECT_EQ(r.grace_end, 6000u);
  EXPECT_EQ(ghttp_rate_window_end(&r, kWindow), 16000u);
  EXPECT_FALSE(r.failed);
}

TEST(Rate, OctetsBeforeTheWindowOpensAreNotCountedButAreProgress) {
  GHTTP_Rate r{};
  ghttp_rate_start(&r, 0, 5000);
  ghttp_rate_progress(&r, 3000, 777);
  EXPECT_EQ(r.last, 3000u);
  EXPECT_EQ(r.win_bytes, 0u);
  ghttp_rate_progress(&r, 5000, 40);
  EXPECT_EQ(r.win_bytes, 40u);
}

TEST(Rate, AWindowAtTheFloorPassesAndOneByteBelowFails) {
  GHTTP_Rate r{};
  ghttp_rate_start(&r, 0, 0);
  ghttp_rate_progress(&r, 5000, 1000);
  ghttp_rate_roll(&r, kWindow, kWindow, kFloor);
  EXPECT_FALSE(r.failed);
  EXPECT_EQ(r.win_start, 10000u);
  EXPECT_EQ(r.win_bytes, 0u);
  ghttp_rate_progress(&r, 15000, 999);
  ghttp_rate_roll(&r, 20000, kWindow, kFloor);
  EXPECT_TRUE(r.failed);
}

TEST(Rate, ANeverEndedWindowIsNotJudgedEarly) {
  GHTTP_Rate r{};
  ghttp_rate_start(&r, 0, 0);
  ghttp_rate_roll(&r, kWindow - 1, kWindow, kFloor);
  EXPECT_FALSE(r.failed);
  ghttp_rate_roll(&r, kWindow, kWindow, kFloor);
  EXPECT_TRUE(r.failed);
}

TEST(Rate, ARestartKeepsTheGraceAndForgetsTheWindowBeforeIt) {
  GHTTP_Rate r{};
  ghttp_rate_start(&r, 0, 5000);
  ghttp_rate_progress(&r, 6000, 10);
  ghttp_rate_restart(&r, 20000);
  EXPECT_EQ(r.last, 20000u);
  EXPECT_EQ(r.win_start, 20000u);
  EXPECT_EQ(r.win_bytes, 0u);
  // A restart before the grace ends opens the window at the grace's end.
  ghttp_rate_start(&r, 0, 5000);
  ghttp_rate_restart(&r, 1000);
  EXPECT_EQ(r.win_start, 5000u);
}

TEST(Rate, AWindowOpenedLaterStartsAtTheLaterOfNowAndTheGraceEnd) {
  GHTTP_Rate r{};
  ghttp_rate_set_grace(&r, 100, 400);
  ghttp_rate_open_window(&r, 200);
  EXPECT_EQ(r.win_start, 500u);
  EXPECT_EQ(r.last, 200u);
  ghttp_rate_open_window(&r, 900);
  EXPECT_EQ(r.win_start, 900u);
}

TEST(Rate, ALongSilenceEndsEveryWindowItSpannedAtTheFirstFailure) {
  GHTTP_Rate r{};
  ghttp_rate_start(&r, 0, 0);
  ghttp_rate_roll(&r, 5 * kWindow, kWindow, kFloor);
  EXPECT_TRUE(r.failed);
  EXPECT_EQ(r.win_start, 0u);
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
