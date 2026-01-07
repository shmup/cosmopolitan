/*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
│ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
╞══════════════════════════════════════════════════════════════════════════════╡
│ Copyright 2026 Justine Alexandra Roberts Tunney                              │
│                                                                              │
│ Permission to use, copy, modify, and/or distribute this software for         │
│ any purpose with or without fee is hereby granted, provided that the         │
│ above copyright notice and this permission notice appear in all copies.      │
│                                                                              │
│ THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL                │
│ WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED                │
│ WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE             │
│ AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL         │
│ DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR        │
│ PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER               │
│ TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR             │
│ PERFORMANCE OF THIS SOFTWARE.                                                │
╚─────────────────────────────────────────────────────────────────────────────*/
#include "libc/testlib/testlib.h"
#include "libc/str/str.h"
#include "libc/mem/mem.h"

// test helpers to call internal functions
void WsMaskPayload(uint8_t *data, size_t len, uint32_t mask);

typedef struct {
  bool is_secure;
  char *host;
  int port;
  char *path;
} WsUrl;

int WsParseUrl(const char *url, WsUrl *out, char **err);
void WsFreeUrl(WsUrl *url);

TEST(websocket, maskPayload) {
  uint8_t data[] = "Hello";
  uint32_t mask = 0x12345678;

  // mask the data
  WsMaskPayload(data, 5, mask);

  // verify it changed
  ASSERT_NE('H', data[0]);

  // unmask by applying same operation
  WsMaskPayload(data, 5, mask);

  // should be back to original
  ASSERT_EQ('H', data[0]);
  ASSERT_EQ('e', data[1]);
  ASSERT_EQ('l', data[2]);
  ASSERT_EQ('l', data[3]);
  ASSERT_EQ('o', data[4]);
}

TEST(websocket, parseUrlBasicWs) {
  WsUrl url;
  char *err = NULL;
  int rc = WsParseUrl("ws://example.com/path", &url, &err);

  ASSERT_EQ(0, rc);
  ASSERT_FALSE(url.is_secure);
  ASSERT_STREQ("example.com", url.host);
  ASSERT_EQ(80, url.port);
  ASSERT_STREQ("/path", url.path);

  WsFreeUrl(&url);
}

TEST(websocket, parseUrlBasicWss) {
  WsUrl url;
  char *err = NULL;
  int rc = WsParseUrl("wss://secure.example.com/api", &url, &err);

  ASSERT_EQ(0, rc);
  ASSERT_TRUE(url.is_secure);
  ASSERT_STREQ("secure.example.com", url.host);
  ASSERT_EQ(443, url.port);
  ASSERT_STREQ("/api", url.path);

  WsFreeUrl(&url);
}

TEST(websocket, parseUrlWithPort) {
  WsUrl url;
  char *err = NULL;
  int rc = WsParseUrl("ws://example.com:8080/path", &url, &err);

  ASSERT_EQ(0, rc);
  ASSERT_STREQ("example.com", url.host);
  ASSERT_EQ(8080, url.port);

  WsFreeUrl(&url);
}

TEST(websocket, parseUrlWithQuery) {
  WsUrl url;
  char *err = NULL;
  int rc = WsParseUrl("wss://api.example.com/sub?foo=bar&baz=qux", &url, &err);

  ASSERT_EQ(0, rc);
  ASSERT_STREQ("/sub?foo=bar&baz=qux", url.path);

  WsFreeUrl(&url);
}

TEST(websocket, parseUrlInvalidScheme) {
  WsUrl url;
  char *err = NULL;
  int rc = WsParseUrl("http://example.com/path", &url, &err);

  ASSERT_EQ(-1, rc);
  ASSERT_NE(NULL, err);
  free(err);
}
