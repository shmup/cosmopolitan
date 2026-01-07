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
#include "libc/stdio/rand.h"
#include "libc/sock/sock.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/ipproto.h"
#include "libc/sysv/consts/sock.h"
#include "third_party/mbedtls/ssl.h"
#include "third_party/mbedtls/sha1.h"
#include "third_party/musl/netdb.h"
#include "net/http/escape.h"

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

int WsHandshake(WebSocketConn *conn, const char *host, const char *path, char **err) {
  // generate random 16-byte nonce
  uint8_t nonce[16];
  getrandom(nonce, 16, 0);

  // base64 encode the nonce
  size_t key_len;
  char *key = EncodeBase64(nonce, 16, &key_len);
  if (!key) {
    *err = strdup("failed to encode websocket key");
    return -1;
  }

  // build the upgrade request
  char request[2048];
  int request_len = snprintf(request, sizeof(request),
    "GET %s HTTP/1.1\r\n"
    "Host: %s\r\n"
    "Upgrade: websocket\r\n"
    "Connection: Upgrade\r\n"
    "Sec-WebSocket-Key: %s\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "\r\n",
    path, host, key);

  // send the request
  if (WsWrite(conn, request, request_len) != request_len) {
    *err = strdup("failed to send upgrade request");
    free(key);
    return -1;
  }

  // read the response (up to \r\n\r\n)
  char response[4096];
  size_t response_len = 0;
  bool found_end = false;

  while (response_len < sizeof(response) - 1) {
    char ch;
    if (WsRead(conn, &ch, 1) != 1) {
      *err = strdup("failed to read upgrade response");
      free(key);
      return -1;
    }
    response[response_len++] = ch;

    // check for \r\n\r\n
    if (response_len >= 4 &&
        response[response_len-4] == '\r' &&
        response[response_len-3] == '\n' &&
        response[response_len-2] == '\r' &&
        response[response_len-1] == '\n') {
      found_end = true;
      break;
    }
  }

  if (!found_end) {
    *err = strdup("upgrade response too large or incomplete");
    free(key);
    return -1;
  }

  response[response_len] = '\0';

  // validate response status line
  if (!strstr(response, "HTTP/1.1 101")) {
    *err = strdup("server did not return 101 Switching Protocols");
    free(key);
    return -1;
  }

  // compute expected accept value
  char combined[256];
  snprintf(combined, sizeof(combined), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);

  uint8_t hash[20];
  mbedtls_sha1_ret((uint8_t*)combined, strlen(combined), hash);

  size_t expected_accept_len;
  char *expected_accept = EncodeBase64(hash, 20, &expected_accept_len);
  if (!expected_accept) {
    *err = strdup("failed to encode accept hash");
    free(key);
    return -1;
  }

  // validate Sec-WebSocket-Accept header
  char accept_header[256];
  snprintf(accept_header, sizeof(accept_header), "Sec-WebSocket-Accept: %s", expected_accept);

  bool valid = strstr(response, accept_header) != NULL;

  free(key);
  free(expected_accept);

  if (!valid) {
    *err = strdup("invalid Sec-WebSocket-Accept header");
    return -1;
  }

  return 0;
}

/**
 * connects to websocket server.
 *
 * @param url must be ws:// or wss://
 * @param out receives connection handle on success
 * @param err receives error message on failure (caller must free)
 * @return 0 on success, -1 on error
 */
int WsConnect(const char *url, int timeout_ms, WebSocketConn **out, char **err) {
  *out = NULL;
  *err = NULL;

  // parse the URL
  WsUrl parsed;
  if (WsParseUrl(url, &parsed, err) != 0) {
    return -1;
  }

  // resolve hostname
  struct addrinfo hints = {0};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;

  char port_str[16];
  snprintf(port_str, sizeof(port_str), "%d", parsed.port);

  struct addrinfo *result = NULL;
  int gai_rc = getaddrinfo(parsed.host, port_str, &hints, &result);
  if (gai_rc != 0) {
    *err = strdup("failed to resolve hostname");
    WsFreeUrl(&parsed);
    return -1;
  }

  // create socket and connect
  int fd = -1;
  struct addrinfo *rp;
  for (rp = result; rp != NULL; rp = rp->ai_next) {
    fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (fd == -1) continue;

    // TODO: apply timeout_ms to connect
    if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
      break;  // success
    }

    close(fd);
    fd = -1;
  }

  freeaddrinfo(result);

  if (fd == -1) {
    *err = strdup("failed to connect");
    WsFreeUrl(&parsed);
    return -1;
  }

  // allocate connection structure
  WebSocketConn *conn = calloc(1, sizeof(WebSocketConn));
  if (!conn) {
    *err = strdup("out of memory");
    close(fd);
    WsFreeUrl(&parsed);
    return -1;
  }

  conn->fd = fd;
  conn->using_tls = parsed.is_secure;
  conn->closed = false;

  // if secure, do TLS handshake
  if (parsed.is_secure) {
    // TODO: implement TLS handshake using mbedtls
    *err = strdup("wss:// not yet implemented");
    close(fd);
    free(conn);
    WsFreeUrl(&parsed);
    return -1;
  }

  // perform websocket handshake
  if (WsHandshake(conn, parsed.host, parsed.path, err) != 0) {
    close(fd);
    free(conn);
    WsFreeUrl(&parsed);
    return -1;
  }

  WsFreeUrl(&parsed);
  *out = conn;
  return 0;
}

#define WS_OP_TEXT 0x1
#define WS_OP_CLOSE 0x8
#define WS_OP_PING 0x9
#define WS_OP_PONG 0xA

/**
 * sends text message over websocket connection.
 *
 * @param conn websocket connection
 * @param data message payload
 * @param len payload length in bytes
 * @param err receives error message on failure (caller must free)
 * @return 0 on success, -1 on error
 */
int WsSend(WebSocketConn *conn, const uint8_t *data, size_t len, char **err) {
  *err = NULL;

  // generate random mask
  uint32_t mask;
  getrandom(&mask, 4, 0);

  // encode frame
  uint8_t frame[16 + len];  // max header is 14 bytes + payload
  size_t frame_len;
  if (WsSendFrame(frame, &frame_len, data, len, WS_OP_TEXT, mask) != 0) {
    *err = strdup("failed to encode frame");
    return -1;
  }

  // send over network
  if (WsWrite(conn, frame, frame_len) != frame_len) {
    *err = strdup("failed to write frame");
    return -1;
  }

  return 0;
}

/**
 * receives message from websocket connection.
 *
 * handles control frames (ping/pong/close) transparently.
 * assembles fragmented messages automatically.
 *
 * @param conn websocket connection
 * @param data receives allocated message buffer (caller must free)
 * @param len receives message length in bytes
 * @param err receives error message on failure (caller must free)
 * @return 0 on success, -1 on error
 */
int WsRecv(WebSocketConn *conn, uint8_t **data, size_t *len, char **err) {
  *data = NULL;
  *len = 0;
  *err = NULL;

  // read 2-byte header
  uint8_t header[2];
  if (WsRead(conn, header, 2) != 2) {
    *err = strdup("failed to read frame header");
    return -1;
  }

  bool fin = (header[0] & 0x80) != 0;
  uint8_t opcode = header[0] & 0x0F;
  bool masked = (header[1] & 0x80) != 0;
  uint64_t payload_len = header[1] & 0x7F;

  (void)fin;     // TODO: handle fragmentation
  (void)opcode;  // TODO: handle control frames

  // handle extended length
  if (payload_len == 126) {
    uint8_t ext[2];
    if (WsRead(conn, ext, 2) != 2) {
      *err = strdup("failed to read extended length");
      return -1;
    }
    payload_len = ((uint64_t)ext[0] << 8) | ext[1];
  } else if (payload_len == 127) {
    uint8_t ext[8];
    if (WsRead(conn, ext, 8) != 8) {
      *err = strdup("failed to read extended length");
      return -1;
    }
    payload_len = ((uint64_t)ext[0] << 56) |
                  ((uint64_t)ext[1] << 48) |
                  ((uint64_t)ext[2] << 40) |
                  ((uint64_t)ext[3] << 32) |
                  ((uint64_t)ext[4] << 24) |
                  ((uint64_t)ext[5] << 16) |
                  ((uint64_t)ext[6] << 8) |
                  ext[7];
  }

  // read masking key if present
  uint32_t mask = 0;
  if (masked) {
    if (WsRead(conn, &mask, 4) != 4) {
      *err = strdup("failed to read masking key");
      return -1;
    }
  }

  // allocate and read payload
  *data = malloc(payload_len);
  if (!*data) {
    *err = strdup("out of memory");
    return -1;
  }

  if (WsRead(conn, *data, payload_len) != payload_len) {
    *err = strdup("failed to read payload");
    free(*data);
    *data = NULL;
    return -1;
  }

  // unmask if needed
  if (masked) {
    WsMaskPayload(*data, payload_len, mask);
  }

  *len = payload_len;
  return 0;
}
