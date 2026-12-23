/**
 * @file
 *
 * The rules for sending that every version shares.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstdint>
#include <cstring>

namespace {

bool Sendable(const std::string & name, const std::string & value) {
  return ghttp_field_is_sendable(
      name.data(), name.size(), value.data(), value.size());
}

bool Trailer(const std::string & name) {
  return ghttp_field_may_be_trailer(name.data(), name.size());
}

int Rule(const std::string & method, int status) {
  GHTTP_ContentRule rule = static_cast<GHTTP_ContentRule>(0);
  EXPECT_EQ(ghttp_response_content_rule(
                method.data(), method.size(), status, &rule),
      GHTTP_OK)
      << method << " " << status;
  return rule;
}

GHTTP_SentLength Start(GHTTP_ContentRule rule, bool declared, uint64_t length) {
  GHTTP_SentLength c;
  std::memset(&c, 0x5A, sizeof c);
  EXPECT_EQ(ghttp_sent_length_start(&c, rule, declared, length), GHTTP_OK);
  EXPECT_EQ(c.sent, 0u);
  return c;
}

} // namespace

// ---- Fields ------------------------------------------------------------------

TEST(RulesField, NoneCanSplitTheHead) {
  for (int c = 0; c < 256; c++) {
    const std::string octet(1, static_cast<char>(c));
    EXPECT_EQ(Sendable("X-A", "a" + octet + "b"),
        c == '\t' || (c >= 0x20 && c != 0x7F))
        << c << " [check: rules-field-value]";
    const bool token = std::isalnum(c) != 0 ||
        (c != 0 && std::strchr("!#$%&'*+-.^_`|~", c) != nullptr);
    EXPECT_EQ(Sendable("X" + octet, "1"), token && c < 0x80)
        << c << " [check: rules-field-name]";
  }
  EXPECT_TRUE(Sendable("X-A", ""));
  EXPECT_TRUE(ghttp_field_is_sendable("X-A", 3, nullptr, 0));
  EXPECT_FALSE(ghttp_field_is_sendable("X-A", 3, nullptr, 1));
  EXPECT_FALSE(ghttp_field_is_sendable(nullptr, 0, "a", 1));
  EXPECT_FALSE(Sendable("", "a"));
}

TEST(RulesField, WhatHasToBeKnownFirstIsNoTrailer) {
  for (const char * name : {"Content-Length", "Transfer-Encoding", "TE",
           "Trailer", "Connection", "Keep-Alive", "Proxy-Connection", "Upgrade",
           "Host", "Expect", "Max-Forwards", "Range", "If-Match",
           "If-None-Match", "If-Modified-Since", "If-Unmodified-Since",
           "If-Range", "Authorization", "Proxy-Authorization",
           "WWW-Authenticate", "Proxy-Authenticate", "Authentication-Info",
           "Proxy-Authentication-Info", "Cookie", "Set-Cookie", "Age",
           "Cache-Control", "Expires", "Pragma", "Date", "Location",
           "Retry-After", "Vary", "Strict-Transport-Security", "Content-Type",
           "Content-Encoding", "Content-Language", "Content-Location",
           "Content-Range", "cOnTeNt-TyPe"}) {
    EXPECT_FALSE(Trailer(name)) << name << " [check: rules-trailer]";
  }
  // Fields made for a trailer section, one that starts as a refused one does,
  // and one that is the start of a refused one.
  for (const char * name : {"Digest", "Content-Digest", "Server-Timing", "ETag",
           "Grpc-Status", "Host-Name", "Hos"}) {
    EXPECT_TRUE(Trailer(name)) << name;
  }
  EXPECT_FALSE(Trailer(""));
  EXPECT_FALSE(ghttp_field_may_be_trailer(nullptr, 0));
}

// ---- Whether a response has content --------------------------------------------

TEST(RulesContent, HeadOneXxTwoOhFourAndThreeOhFourHaveNone) {
  for (int status = 200; status < 600; status++) {
    EXPECT_EQ(Rule("HEAD", status), GHTTP_CONTENT_NONE)
        << status << " [check: rules-content-head]";
  }
  for (int status = 100; status < 600; status++) {
    const bool none = status < 200 || status == 204 || status == 304;
    EXPECT_EQ(Rule("GET", status),
        none ? GHTTP_CONTENT_NONE : GHTTP_CONTENT_FRAMED)
        << status << " [check: rules-content-status]";
  }
}

TEST(RulesContent, ATwoXxToConnectIsATunnelAndOnlyThat) {
  EXPECT_EQ(Rule("CONNECT", 200), GHTTP_CONTENT_TUNNEL)
      << "[check: rules-content-tunnel]";
  EXPECT_EQ(Rule("CONNECT", 299), GHTTP_CONTENT_TUNNEL);
  EXPECT_EQ(Rule("CONNECT", 407), GHTTP_CONTENT_FRAMED);
  // Methods are case-sensitive.
  EXPECT_EQ(Rule("connect", 200), GHTTP_CONTENT_FRAMED);
  EXPECT_EQ(Rule("head", 200), GHTTP_CONTENT_FRAMED);
  EXPECT_EQ(Rule("", 200), GHTTP_CONTENT_FRAMED);
}

TEST(RulesContent, RefusesBadArguments) {
  GHTTP_ContentRule rule = GHTTP_CONTENT_TUNNEL;
  for (int status : {-1, 0, 99, 600}) {
    EXPECT_EQ(ghttp_response_content_rule("GET", 3, status, &rule),
        GHTTP_ERR_INVALID)
        << status;
  }
  EXPECT_EQ(ghttp_response_content_rule("GET", 3, 200, nullptr),
      GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_response_content_rule(nullptr, 3, 200, &rule),
      GHTTP_ERR_INVALID);
  EXPECT_EQ(rule, GHTTP_CONTENT_TUNNEL) << "written only on success";
  EXPECT_EQ(ghttp_response_content_rule(nullptr, 0, 200, &rule), GHTTP_OK);
}

// ---- Declared against sent ------------------------------------------------------

TEST(RulesLength, FramedContentMustMeetItsDeclaredLengthExactly) {
  GHTTP_SentLength c = Start(GHTTP_CONTENT_FRAMED, true, 10);
  EXPECT_EQ(ghttp_sent_length_end(&c), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_sent_length_add(&c, 4), GHTTP_OK);
  EXPECT_EQ(ghttp_sent_length_add(&c, 0), GHTTP_OK);
  EXPECT_EQ(ghttp_sent_length_end(&c), GHTTP_ERR_INVALID)
      << "[check: rules-length-short]";
  // One octet past the declared length is refused, and leaves the count.
  EXPECT_EQ(ghttp_sent_length_add(&c, 7), GHTTP_ERR_INVALID)
      << "[check: rules-length-long]";
  EXPECT_EQ(c.sent, 4u);
  EXPECT_EQ(ghttp_sent_length_add(&c, 6), GHTTP_OK);
  EXPECT_EQ(ghttp_sent_length_end(&c), GHTTP_OK);
  EXPECT_EQ(ghttp_sent_length_add(&c, 1), GHTTP_ERR_INVALID);
}

TEST(RulesLength, UndeclaredFramedContentHasNoBound) {
  GHTTP_SentLength c = Start(GHTTP_CONTENT_FRAMED, false, 12345);
  EXPECT_EQ(c.length, 0u);
  EXPECT_EQ(ghttp_sent_length_end(&c), GHTTP_OK);
  EXPECT_EQ(ghttp_sent_length_add(&c, SIZE_MAX), GHTTP_OK);
  EXPECT_EQ(ghttp_sent_length_end(&c), GHTTP_OK);
  // But the count does not wrap.
  c.sent = UINT64_MAX - 1;
  EXPECT_EQ(ghttp_sent_length_add(&c, 2), GHTTP_ERR_INVALID)
      << "[check: rules-length-wrap]";
  EXPECT_EQ(ghttp_sent_length_add(&c, 1), GHTTP_OK);
}

// A response to HEAD or a 304 may declare the length of the content it does not
// carry: the end is not a shortfall, and any content is refused.
TEST(RulesLength, ADeclaredLengthWithNoContentIsNotAShortfall) {
  for (bool declared : {false, true}) {
    GHTTP_SentLength c = Start(GHTTP_CONTENT_NONE, declared, 5000);
    EXPECT_EQ(ghttp_sent_length_end(&c), GHTTP_OK)
        << declared << " [check: rules-length-none-end]";
    EXPECT_EQ(ghttp_sent_length_add(&c, 0), GHTTP_OK) << declared;
    EXPECT_EQ(ghttp_sent_length_add(&c, 1), GHTTP_ERR_INVALID)
        << declared << " [check: rules-length-none-add]";
    EXPECT_EQ(c.sent, 0u);
  }
}

TEST(RulesLength, ATunnelDeclaresNoLength) {
  GHTTP_SentLength c;
  EXPECT_EQ(ghttp_sent_length_start(&c, GHTTP_CONTENT_TUNNEL, true, 10),
      GHTTP_ERR_INVALID)
      << "[check: rules-length-tunnel]";
  c = Start(GHTTP_CONTENT_TUNNEL, false, 0);
  EXPECT_EQ(ghttp_sent_length_add(&c, 1 << 20), GHTTP_OK);
  EXPECT_EQ(ghttp_sent_length_end(&c), GHTTP_OK);
}

TEST(RulesLength, RefusesNullAndARuleOutsideTheEnum) {
  GHTTP_SentLength c = Start(GHTTP_CONTENT_FRAMED, true, 7);
  EXPECT_EQ(ghttp_sent_length_start(nullptr, GHTTP_CONTENT_FRAMED, false, 0),
      GHTTP_ERR_INVALID);
  // 0 lies within the range the enumeration can hold.
  EXPECT_EQ(ghttp_sent_length_start(
                &c, static_cast<GHTTP_ContentRule>(0), false, 0),
      GHTTP_ERR_INVALID);
  EXPECT_EQ(c.length, 7u) << "written only on success";
  EXPECT_EQ(ghttp_sent_length_add(nullptr, 1), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_sent_length_end(nullptr), GHTTP_ERR_INVALID);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
