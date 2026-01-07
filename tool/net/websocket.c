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
#include "libc/calls/calls.h"
#include "third_party/mbedtls/ssl.h"

typedef struct {
  bool is_secure;
  char *host;
  int port;
  char *path;
} WsUrl;

typedef struct {
  int fd;
  bool using_tls;
  mbedtls_ssl_context *ssl;
  mbedtls_ssl_config *ssl_config;
  bool closed;
} WebSocketConn;

void WsMaskPayload(uint8_t *data, size_t len, uint32_t mask) {
  uint8_t *m = (uint8_t*)&mask;
  for (size_t i = 0; i < len; i++) {
    data[i] ^= m[i % 4];
  }
}

int WsSendFrame(uint8_t *out, size_t *out_len, const uint8_t *data, size_t len, uint8_t opcode, uint32_t mask) {
  size_t pos = 0;

  // byte 0: FIN=1, RSV=0, OPCODE
  out[pos++] = 0x80 | opcode;

  // byte 1: MASK=1, LEN
  if (len < 126) {
    out[pos++] = 0x80 | len;
  } else if (len < 65536) {
    out[pos++] = 0x80 | 126;
    // 2-byte extended length (big-endian)
    out[pos++] = (len >> 8) & 0xFF;
    out[pos++] = len & 0xFF;
  } else {
    out[pos++] = 0x80 | 127;
    // 8-byte extended length (big-endian)
    out[pos++] = (len >> 56) & 0xFF;
    out[pos++] = (len >> 48) & 0xFF;
    out[pos++] = (len >> 40) & 0xFF;
    out[pos++] = (len >> 32) & 0xFF;
    out[pos++] = (len >> 24) & 0xFF;
    out[pos++] = (len >> 16) & 0xFF;
    out[pos++] = (len >> 8) & 0xFF;
    out[pos++] = len & 0xFF;
  }

  // masking key (4 bytes)
  memcpy(out + pos, &mask, 4);
  pos += 4;

  // masked payload
  memcpy(out + pos, data, len);
  WsMaskPayload(out + pos, len, mask);
  pos += len;

  *out_len = pos;
  return 0;
}

int WsRecvFrame(const uint8_t *in, size_t in_len, uint8_t **data, size_t *len, uint8_t *opcode, bool *fin) {
  if (in_len < 2) return -1;

  size_t pos = 0;

  // byte 0: FIN, RSV, OPCODE
  *fin = (in[pos] & 0x80) != 0;
  *opcode = in[pos] & 0x0F;
  pos++;

  // byte 1: MASK, LEN
  bool masked = (in[pos] & 0x80) != 0;
  uint64_t payload_len = in[pos] & 0x7F;
  pos++;

  // handle extended length
  if (payload_len == 126) {
    if (in_len < pos + 2) return -1;
    payload_len = ((uint64_t)in[pos] << 8) | in[pos + 1];
    pos += 2;
  } else if (payload_len == 127) {
    if (in_len < pos + 8) return -1;
    payload_len = ((uint64_t)in[pos] << 56) |
                  ((uint64_t)in[pos + 1] << 48) |
                  ((uint64_t)in[pos + 2] << 40) |
                  ((uint64_t)in[pos + 3] << 32) |
                  ((uint64_t)in[pos + 4] << 24) |
                  ((uint64_t)in[pos + 5] << 16) |
                  ((uint64_t)in[pos + 6] << 8) |
                  in[pos + 7];
    pos += 8;
  }

  // read masking key if present
  uint32_t mask = 0;
  if (masked) {
    if (in_len < pos + 4) return -1;
    memcpy(&mask, in + pos, 4);
    pos += 4;
  }

  // check we have enough data for payload
  if (in_len < pos + payload_len) return -1;

  // allocate and copy payload
  *data = malloc(payload_len);
  if (!*data) return -1;
  memcpy(*data, in + pos, payload_len);
  *len = payload_len;

  // unmask if needed
  if (masked) {
    WsMaskPayload(*data, payload_len, mask);
  }

  return 0;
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

ssize_t WsRead(WebSocketConn *conn, void *buf, size_t len) {
  size_t total = 0;
  uint8_t *ptr = (uint8_t *)buf;

  while (total < len) {
    ssize_t n;
    if (conn->using_tls) {
      n = mbedtls_ssl_read(conn->ssl, ptr + total, len - total);
      if (n <= 0) return -1;
    } else {
      n = read(conn->fd, ptr + total, len - total);
      if (n <= 0) return -1;
    }
    total += n;
  }

  return total;
}

ssize_t WsWrite(WebSocketConn *conn, const void *buf, size_t len) {
  size_t total = 0;
  const uint8_t *ptr = (const uint8_t *)buf;

  while (total < len) {
    ssize_t n;
    if (conn->using_tls) {
      n = mbedtls_ssl_write(conn->ssl, ptr + total, len - total);
      if (n <= 0) return -1;
    } else {
      n = write(conn->fd, ptr + total, len - total);
      if (n <= 0) return -1;
    }
    total += n;
  }

  return total;
}
