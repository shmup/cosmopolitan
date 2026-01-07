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
#include <stdint.h>
#include <stdbool.h>
#include "libc/str/str.h"
#include "libc/mem/mem.h"
#include "libc/fmt/conv.h"

typedef struct {
  bool is_secure;
  char *host;
  int port;
  char *path;
} WsUrl;

void WsMaskPayload(uint8_t *data, size_t len, uint32_t mask) {
  uint8_t *m = (uint8_t*)&mask;
  for (size_t i = 0; i < len; i++) {
    data[i] ^= m[i % 4];
  }
}

int WsParseUrl(const char *url, WsUrl *out, char **err) {
  const char *p = url;

  // parse scheme
  if (strncmp(p, "ws://", 5) == 0) {
    out->is_secure = false;
    out->port = 80;
    p += 5;
  } else if (strncmp(p, "wss://", 6) == 0) {
    out->is_secure = true;
    out->port = 443;
    p += 6;
  } else {
    *err = strdup("invalid scheme (expected ws:// or wss://)");
    return -1;
  }

  // find end of host (either :port, /path, or end of string)
  const char *host_start = p;
  const char *host_end = p;
  while (*host_end && *host_end != ':' && *host_end != '/') {
    host_end++;
  }

  // extract host
  size_t host_len = host_end - host_start;
  out->host = malloc(host_len + 1);
  memcpy(out->host, host_start, host_len);
  out->host[host_len] = '\0';

  p = host_end;

  // parse optional port
  if (*p == ':') {
    p++;
    const char *port_start = p;
    while (*p >= '0' && *p <= '9') {
      p++;
    }
    char *port_str = strndup(port_start, p - port_start);
    out->port = atoi(port_str);
    free(port_str);
  }

  // parse path (everything else)
  if (*p == '\0') {
    out->path = strdup("/");
  } else {
    out->path = strdup(p);
  }

  return 0;
}

void WsFreeUrl(WsUrl *url) {
  free(url->host);
  free(url->path);
}
