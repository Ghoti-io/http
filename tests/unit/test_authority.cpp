/**
 * @file
 *
 * ghttp_authority_parse, RFC 3986 section 3.2's `host [ ":" port ]`, and the
 * refusal of a request whose Host is not one (RFC 9112 section 3.2).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <functional>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

using namespace ghttptest;

namespace {

struct Parsed {
  GHTTP_Result result;
  GHTTP_HostKind kind = GHTTP_HOST_REG_NAME;
  std::string host;
  bool has_port = false;
  unsigned port = 0;
};

Parsed parse(const std::string & text) {
  GHTTP_Authority a{};
  Parsed p;
  // A heap copy of exactly the text's size, so a read past it is one the
  // sanitizers see.
  std::vector<char> exact(text.begin(), text.end());
  p.result = ghttp_authority_parse(exact.data(), exact.size(), &a);
  if (p.result == GHTTP_OK) {
    p.kind = a.host_kind;
    p.host.assign(a.host, a.host_len);
    p.has_port = a.has_port;
    p.port = a.port;
  }
  return p;
}

struct Good {
  const char * text;
  GHTTP_HostKind kind;
  const char * host;
  bool has_port;
  unsigned port;
};

}  // namespace

TEST(Authority, EveryHostFormOfRfc3986Section3_2_2) {
  const Good cases[] = {
      {"example.com", GHTTP_HOST_REG_NAME, "example.com", false, 0},
      {"TOY.TEST.", GHTTP_HOST_REG_NAME, "TOY.TEST.", false, 0},
      {"a_b-c~d", GHTTP_HOST_REG_NAME, "a_b-c~d", false, 0},
      {"sub!$&'()*+,;=", GHTTP_HOST_REG_NAME, "sub!$&'()*+,;=", false, 0},
      {"a%2Eb", GHTTP_HOST_REG_NAME, "a%2Eb", false, 0},
      {"", GHTTP_HOST_REG_NAME, "", false, 0},
      {"127.0.0.1", GHTTP_HOST_IPV4, "127.0.0.1", false, 0},
      {"255.255.255.0", GHTTP_HOST_IPV4, "255.255.255.0", false, 0},
      /* First match wins: what is no IPv4address is a name. */
      {"999.1.1.1", GHTTP_HOST_REG_NAME, "999.1.1.1", false, 0},
      {"01.2.3.4", GHTTP_HOST_REG_NAME, "01.2.3.4", false, 0},
      {"1.2.3", GHTTP_HOST_REG_NAME, "1.2.3", false, 0},
      {"1.2.3.4.5", GHTTP_HOST_REG_NAME, "1.2.3.4.5", false, 0},
      {"[::1]", GHTTP_HOST_IPV6, "::1", false, 0},
      {"[::]", GHTTP_HOST_IPV6, "::", false, 0},
      {"[1:2:3:4:5:6:7:8]", GHTTP_HOST_IPV6, "1:2:3:4:5:6:7:8", false, 0},
      {"[1:2:3:4:5:6:7::]", GHTTP_HOST_IPV6, "1:2:3:4:5:6:7::", false, 0},
      {"[::2:3:4:5:6:7:8]", GHTTP_HOST_IPV6, "::2:3:4:5:6:7:8", false, 0},
      {"[2001:DB8::a]", GHTTP_HOST_IPV6, "2001:DB8::a", false, 0},
      {"[::ffff:192.0.2.1]", GHTTP_HOST_IPV6, "::ffff:192.0.2.1", false, 0},
      {"[1:2:3:4:5:6:192.0.2.1]", GHTTP_HOST_IPV6, "1:2:3:4:5:6:192.0.2.1", false, 0},
      {"[v1.a:b]", GHTTP_HOST_IPVFUTURE, "v1.a:b", false, 0},
      {"[VfF.!]", GHTTP_HOST_IPVFUTURE, "VfF.!", false, 0},
  };
  for (const Good & c : cases) {
    Parsed p = parse(c.text);
    ASSERT_EQ(p.result, GHTTP_OK) << c.text;
    EXPECT_EQ(p.kind, c.kind) << c.text;
    EXPECT_EQ(p.host, c.host) << c.text;
    EXPECT_EQ(p.has_port, c.has_port) << c.text;
    EXPECT_EQ(p.port, c.port) << c.text;
  }
}

TEST(Authority, PortsAreDigitsAndAnEmptyOneIsNone) {
  const Good cases[] = {
      {"a:443", GHTTP_HOST_REG_NAME, "a", true, 443},
      {"a:0", GHTTP_HOST_REG_NAME, "a", true, 0},
      {"a:00080", GHTTP_HOST_REG_NAME, "a", true, 80},
      {"a:65535", GHTTP_HOST_REG_NAME, "a", true, 65535},
      {"a:", GHTTP_HOST_REG_NAME, "a", false, 0},
      {":80", GHTTP_HOST_REG_NAME, "", true, 80},
      {"10.0.0.1:8", GHTTP_HOST_IPV4, "10.0.0.1", true, 8},
      {"[::1]:8443", GHTTP_HOST_IPV6, "::1", true, 8443},
      {"[::1]:", GHTTP_HOST_IPV6, "::1", false, 0},
      {"[v1.x]:9", GHTTP_HOST_IPVFUTURE, "v1.x", true, 9},
  };
  for (const Good & c : cases) {
    Parsed p = parse(c.text);
    ASSERT_EQ(p.result, GHTTP_OK) << c.text;
    EXPECT_EQ(p.kind, c.kind) << c.text;
    EXPECT_EQ(p.host, c.host) << c.text;
    EXPECT_EQ(p.has_port, c.has_port) << c.text;
    EXPECT_EQ(p.port, c.port) << c.text;
  }
}

TEST(Authority, RefusesWhatTheGrammarDoesNot) {
  const char * cases[] = {
      "a b", " a", "a ", "a/b", "a?b", "a#b", "user@host", "a@", "a\"b", "a<b",
      "a\\b", "a|b", "a{b}", "a^b", "a`b", "\x80", "a\x7f",
      "%", "%4", "%zz", "a%2",
      "a:b", "a:1a", "a:-1", "a:65536", "a:4294967297", "a:1:2", "a::1",
      "::1", "1:2:3:4:5:6:7:8",
      "[", "[::1", "[::1]x", "[::1]:x", "[]", "[1.2.3.4]", "[example.com]",
      "[1:2:3:4:5:6:7]", "[1:2:3:4:5:6:7:8:9]", "[1::2::3]", "[:::]",
      "[:1::]", "[1:]", "[::1:]", "[12345::]", "[g::]", "[1:2:3:4:5:6:7::8]",
      "[::1.2.3]", "[::1.2.3.256]", "[::1.2.3.4:1]", "[1:2:3:4:5:6:7:1.2.3.4]",
      "[fe80::1%25eth0]", "[fe80::1%eth0]", "[v.a]", "[v1.]", "[v1a]", "[v1.a/]",
      "[::1]]", "a]",
  };
  for (const char * text : cases) {
    Parsed p = parse(text);
    EXPECT_EQ(p.result, GHTTP_ERR_CORRUPT) << "'" << text << "'";
  }
  /* A NUL is a byte like any other that is not in the grammar. */
  EXPECT_EQ(parse(std::string("a\0b", 3)).result, GHTTP_ERR_CORRUPT);
}

TEST(Authority, ARefusalWritesNothingAndNullArgumentsAreRefused) {
  GHTTP_Authority a{};
  a.port = 7;
  EXPECT_EQ(ghttp_authority_parse("a b", 3, &a), GHTTP_ERR_CORRUPT);
  EXPECT_EQ(a.port, 7);
  EXPECT_EQ(ghttp_authority_parse("a", 1, nullptr), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_authority_parse(nullptr, 1, &a), GHTTP_ERR_INVALID);
  EXPECT_EQ(ghttp_authority_parse(nullptr, 0, &a), GHTTP_OK);
  EXPECT_EQ(a.host_len, 0u);
}

#ifndef _WIN32
/* The system's inet_pton reads the same two grammars: every string of up to
 * seven of these pieces must be judged alike. */
TEST(Authority, AgreesWithInetPtonOnEveryShortAddress) {
  const char * pieces[] = {"", "0", "1", "ffff", "12345", ":", "::", "1.2.3.4", ".", "256", "01"};
  const size_t count = sizeof pieces / sizeof *pieces;
  size_t tried = 0, v6 = 0, v4 = 0;
  std::string text;
  std::function<void(int)> walk = [&](int depth) {
    unsigned char addr[16];
    Parsed p6 = parse("[" + text + "]");
    bool ours6 = p6.result == GHTTP_OK && p6.kind == GHTTP_HOST_IPV6;
    ASSERT_EQ(ours6, inet_pton(AF_INET6, text.c_str(), addr) == 1) << text;
    Parsed p4 = parse(text);
    /* The whole text, not a text with a port after the address. */
    bool ours4 = p4.result == GHTTP_OK && p4.kind == GHTTP_HOST_IPV4 && p4.host == text;
    ASSERT_EQ(ours4, inet_pton(AF_INET, text.c_str(), addr) == 1) << text;
    tried++;
    v6 += ours6;
    v4 += ours4;
    if (depth == 0 || ::testing::Test::HasFatalFailure()) {
      return;
    }
    for (size_t i = 1; i < count; i++) {
      size_t before = text.size();
      text += pieces[i];
      walk(depth - 1);
      text.resize(before);
    }
  };
  walk(6);
  EXPECT_GT(tried, 1000000u);
  EXPECT_GT(v6, 100u) << "the population holds addresses of both kinds";
  EXPECT_GT(v4, 0u);
}
#endif

TEST(HostField, ARequestWithAnInvalidHostIsRefusedInBothVersions_Rfc9112_3_2) {
  for (const char * version : {"1.0", "1.1"}) {
    for (const char * host : {"a b", "a/b", "user@a", "::1", "a:65536", "[::1", "a:x"}) {
      Outcome o = run(crlf(std::string("GET / HTTP/") + version + "\nHost: " + host + "\n\n"));
      EXPECT_EQ(o.result, GHTTP_ERR_CORRUPT) << version << " " << host;
    }
    for (const char * host : {"a", "a:80", "[::1]:443", "127.0.0.1", "", "a:"}) {
      Outcome o = run(crlf(std::string("GET / HTTP/") + version + "\nHost: " + host + "\n\n"));
      EXPECT_EQ(o.result, GHTTP_OK) << version << " " << host;
    }
  }
}

TEST(HostField, TwoHostsAreRefusedInHttp10AsInHttp11_Rfc9112_3_2) {
  Outcome o = run(crlf("GET / HTTP/1.0\nHost: a\nHost: a\n\n"));
  EXPECT_EQ(o.result, GHTTP_ERR_CORRUPT);
  EXPECT_EQ(run(crlf("GET / HTTP/1.0\n\n")).result, GHTTP_OK) << "none at all is 1.0's right";
}

TEST(HostField, TheWriterRefusesAHostTheParserWould) {
  GHTTP_Request * r = nullptr;
  ASSERT_EQ(ghttp_request_create(nullptr, &r), GHTTP_OK);
  ASSERT_EQ(ghttp_headers_add(ghttp_request_headers(r), "Host", "a/b"), GHTTP_OK);
  GHTTP_Buffer * b = nullptr;
  ASSERT_EQ(ghttp_buffer_create(nullptr, &b), GHTTP_OK);
  EXPECT_EQ(ghttp_write_request_head(b, r), GHTTP_ERR_INVALID);
  ghttp_buffer_destroy(b);
  ghttp_request_destroy(r);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
