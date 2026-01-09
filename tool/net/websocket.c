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
#include "third_party/mbedtls/net_sockets.h"
#include "third_party/mbedtls/entropy.h"
#include "third_party/mbedtls/ctr_drbg.h"
#include "third_party/musl/netdb.h"
#include "net/http/escape.h"
#include "third_party/lua/lauxlib.h"
#include "third_party/lua/lua.h"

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

  // message assembly (fragmented frames)
  uint8_t *msg_buf;
  size_t msg_buf_size;
  size_t msg_buf_used;
  bool in_fragment;
} WebSocketConn;

#define WS_OP_CONTINUATION 0x0
#define WS_OP_TEXT 0x1
#define WS_OP_BINARY 0x2
#define WS_OP_CLOSE 0x8
#define WS_OP_PING 0x9
#define WS_OP_PONG 0xA

// simple RNG callback for mbedtls using getrandom
static int WsRngCallback(void *ctx, unsigned char *buf, size_t len) {
  (void)ctx;
  if (getrandom(buf, len, 0) != len) {
    return -1;
  }
  return 0;
}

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

  // find Sec-WebSocket-Accept header in response (case-insensitive)
  const char *accept_line = strcasestr(response, "Sec-WebSocket-Accept:");
  bool valid = false;

  if (accept_line) {
    // skip header name and whitespace
    accept_line += strlen("Sec-WebSocket-Accept:");
    while (*accept_line == ' ' || *accept_line == '\t') {
      accept_line++;
    }

    // compare the accept value (up to \r or \n)
    size_t accept_value_len = 0;
    while (accept_line[accept_value_len] != '\r' &&
           accept_line[accept_value_len] != '\n' &&
           accept_line[accept_value_len] != '\0') {
      accept_value_len++;
    }

    if (accept_value_len == expected_accept_len &&
        memcmp(accept_line, expected_accept, expected_accept_len) == 0) {
      valid = true;
    }
  }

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
    // allocate SSL structures
    conn->ssl = malloc(sizeof(mbedtls_ssl_context));
    conn->ssl_config = malloc(sizeof(mbedtls_ssl_config));
    if (!conn->ssl || !conn->ssl_config) {
      *err = strdup("out of memory for SSL structures");
      free(conn->ssl);
      free(conn->ssl_config);
      close(fd);
      free(conn);
      WsFreeUrl(&parsed);
      return -1;
    }

    // initialize SSL structures
    mbedtls_ssl_init(conn->ssl);
    mbedtls_ssl_config_init(conn->ssl_config);

    // set defaults for TLS client
    int rc = mbedtls_ssl_config_defaults(conn->ssl_config,
                                         MBEDTLS_SSL_IS_CLIENT,
                                         MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) {
      *err = strdup("failed to set SSL config defaults");
      mbedtls_ssl_free(conn->ssl);
      mbedtls_ssl_config_free(conn->ssl_config);
      free(conn->ssl);
      free(conn->ssl_config);
      close(fd);
      free(conn);
      WsFreeUrl(&parsed);
      return -1;
    }

    // set RNG callback
    mbedtls_ssl_conf_rng(conn->ssl_config, WsRngCallback, NULL);

    // skip certificate verification for now (v1 simplification)
    mbedtls_ssl_conf_authmode(conn->ssl_config, MBEDTLS_SSL_VERIFY_NONE);

    // setup SSL context with config
    rc = mbedtls_ssl_setup(conn->ssl, conn->ssl_config);
    if (rc != 0) {
      *err = strdup("failed to setup SSL context");
      mbedtls_ssl_free(conn->ssl);
      mbedtls_ssl_config_free(conn->ssl_config);
      free(conn->ssl);
      free(conn->ssl_config);
      close(fd);
      free(conn);
      WsFreeUrl(&parsed);
      return -1;
    }

    // set hostname for SNI
    rc = mbedtls_ssl_set_hostname(conn->ssl, parsed.host);
    if (rc != 0) {
      *err = strdup("failed to set SSL hostname");
      mbedtls_ssl_free(conn->ssl);
      mbedtls_ssl_config_free(conn->ssl_config);
      free(conn->ssl);
      free(conn->ssl_config);
      close(fd);
      free(conn);
      WsFreeUrl(&parsed);
      return -1;
    }

    // set up BIO (network I/O callbacks)
    mbedtls_ssl_set_bio(conn->ssl, &conn->fd,
                       mbedtls_net_send, mbedtls_net_recv, NULL);

    // perform TLS handshake
    while ((rc = mbedtls_ssl_handshake(conn->ssl)) != 0) {
      if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
        char errbuf[128];
        snprintf(errbuf, sizeof(errbuf), "TLS handshake failed: -0x%04x", -rc);
        *err = strdup(errbuf);
        mbedtls_ssl_free(conn->ssl);
        mbedtls_ssl_config_free(conn->ssl_config);
        free(conn->ssl);
        free(conn->ssl_config);
        close(fd);
        free(conn);
        WsFreeUrl(&parsed);
        return -1;
      }
    }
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

#define WS_OP_CONTINUATION 0x0
#define WS_OP_TEXT 0x1
#define WS_OP_BINARY 0x2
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
  uint8_t *frame = malloc(16 + len);  // max header is 14 bytes + payload
  if (!frame) {
    *err = strdup("out of memory");
    return -1;
  }
  size_t frame_len;
  if (WsSendFrame(frame, &frame_len, data, len, WS_OP_TEXT, mask) != 0) {
    *err = strdup("failed to encode frame");
    free(frame);
    return -1;
  }

  // send over network
  if (WsWrite(conn, frame, frame_len) != frame_len) {
    *err = strdup("failed to write frame");
    free(frame);
    return -1;
  }

  free(frame);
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

  // loop to handle control frames transparently
  while (1) {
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
    uint8_t *payload = malloc(payload_len > 0 ? payload_len : 1);
    if (!payload) {
      *err = strdup("out of memory");
      return -1;
    }

    if (payload_len > 0 && WsRead(conn, payload, payload_len) != payload_len) {
      *err = strdup("failed to read payload");
      free(payload);
      return -1;
    }

    // unmask if needed
    if (masked) {
      WsMaskPayload(payload, payload_len, mask);
    }

    // handle control frames
    if (opcode == WS_OP_CLOSE) {
      conn->closed = true;
      free(payload);
      *err = strdup("connection closed");
      return -1;
    }

    if (opcode == WS_OP_PING) {
      // auto-respond with pong containing same payload
      uint32_t pong_mask;
      getrandom(&pong_mask, 4, 0);
      uint8_t pong_frame[14 + payload_len];
      size_t pong_len;
      if (WsSendFrame(pong_frame, &pong_len, payload, payload_len, WS_OP_PONG, pong_mask) == 0) {
        WsWrite(conn, pong_frame, pong_len);
      }
      free(payload);
      continue;  // loop to read next frame
    }

    if (opcode == WS_OP_PONG) {
      // ignore pongs (we don't send pings in v1)
      free(payload);
      continue;
    }

    // handle data frames (TEXT, BINARY, or CONTINUATION)
    if (opcode == WS_OP_TEXT || opcode == WS_OP_BINARY || opcode == WS_OP_CONTINUATION) {
      // if this is a start frame (TEXT/BINARY) with FIN=0, start fragmentation
      if ((opcode == WS_OP_TEXT || opcode == WS_OP_BINARY) && !fin) {
        conn->in_fragment = true;
        conn->msg_buf_used = 0;
        if (conn->msg_buf_size < payload_len) {
          conn->msg_buf_size = payload_len * 2;
          conn->msg_buf = realloc(conn->msg_buf, conn->msg_buf_size);
          if (!conn->msg_buf) {
            free(payload);
            *err = strdup("out of memory");
            return -1;
          }
        }
        memcpy(conn->msg_buf, payload, payload_len);
        conn->msg_buf_used = payload_len;
        free(payload);
        continue;  // read next frame
      }

      // if this is a continuation frame
      if (opcode == WS_OP_CONTINUATION && conn->in_fragment) {
        // grow buffer if needed
        if (conn->msg_buf_size < conn->msg_buf_used + payload_len) {
          conn->msg_buf_size = (conn->msg_buf_used + payload_len) * 2;
          conn->msg_buf = realloc(conn->msg_buf, conn->msg_buf_size);
          if (!conn->msg_buf) {
            free(payload);
            *err = strdup("out of memory");
            return -1;
          }
        }
        memcpy(conn->msg_buf + conn->msg_buf_used, payload, payload_len);
        conn->msg_buf_used += payload_len;
        free(payload);

        // if this is the final fragment, return assembled message
        if (fin) {
          conn->in_fragment = false;
          *data = malloc(conn->msg_buf_used);
          if (!*data) {
            *err = strdup("out of memory");
            return -1;
          }
          memcpy(*data, conn->msg_buf, conn->msg_buf_used);
          *len = conn->msg_buf_used;
          return 0;
        }

        continue;  // read next fragment
      }

      // if this is a single unfragmented frame (FIN=1)
      if ((opcode == WS_OP_TEXT || opcode == WS_OP_BINARY) && fin) {
        *data = payload;
        *len = payload_len;
        return 0;
      }

      // unexpected fragmentation state
      free(payload);
      *err = strdup("unexpected fragmentation");
      return -1;
    }

    // unexpected opcode
    free(payload);
    *err = strdup("unexpected opcode");
    return -1;
  }
}

/**
 * closes websocket connection and frees resources.
 *
 * sends close frame if not already closed.
 * safe to call with null pointer.
 *
 * @param conn websocket connection (may be null)
 */
void WsClose(WebSocketConn *conn) {
  if (!conn) return;

  // send close frame if not already closed
  if (!conn->closed) {
    uint32_t mask;
    getrandom(&mask, 4, 0);
    uint8_t close_frame[6];
    size_t close_len;
    if (WsSendFrame(close_frame, &close_len, NULL, 0, WS_OP_CLOSE, mask) == 0) {
      WsWrite(conn, close_frame, close_len);
    }
    conn->closed = true;
  }

  // cleanup TLS
  if (conn->ssl) {
    mbedtls_ssl_close_notify(conn->ssl);
    mbedtls_ssl_free(conn->ssl);
    free(conn->ssl);
  }
  if (conn->ssl_config) {
    mbedtls_ssl_config_free(conn->ssl_config);
    free(conn->ssl_config);
  }

  // close socket
  if (conn->fd != -1) {
    close(conn->fd);
  }

  // free buffers
  free(conn->msg_buf);

  // free connection structure
  free(conn);
}

// lua bindings

#define WS_CONN_MT "WebSocketConn"

// ws.connect(url [, options]) → conn or (nil, error)
static int LuaWebSocketConnect(lua_State *L) {
  const char *url = luaL_checkstring(L, 1);
  int timeout_ms = 30000;  // default 30 seconds

  // check for options table
  if (lua_istable(L, 2)) {
    lua_getfield(L, 2, "timeout");
    if (lua_isnumber(L, -1)) {
      timeout_ms = lua_tointeger(L, -1);
    }
    lua_pop(L, 1);
  }

  // connect
  WebSocketConn *conn = NULL;
  char *err = NULL;
  if (WsConnect(url, timeout_ms, &conn, &err) != 0) {
    lua_pushnil(L);
    lua_pushstring(L, err ? err : "connection failed");
    free(err);
    return 2;
  }

  // create userdata
  WebSocketConn **udata = lua_newuserdata(L, sizeof(WebSocketConn *));
  *udata = conn;

  // set metatable
  luaL_getmetatable(L, WS_CONN_MT);
  lua_setmetatable(L, -2);

  return 1;
}

// conn:recv() → msg or (nil, error)
static int LuaWebSocketRecv(lua_State *L) {
  WebSocketConn **udata = luaL_checkudata(L, 1, WS_CONN_MT);
  WebSocketConn *conn = *udata;

  if (!conn) {
    lua_pushnil(L);
    lua_pushstring(L, "connection closed");
    return 2;
  }

  uint8_t *data = NULL;
  size_t len = 0;
  char *err = NULL;

  if (WsRecv(conn, &data, &len, &err) != 0) {
    lua_pushnil(L);
    lua_pushstring(L, err ? err : "recv failed");
    free(err);
    return 2;
  }

  lua_pushlstring(L, (char *)data, len);
  free(data);
  return 1;
}

// conn:send(data) → true or (nil, error)
static int LuaWebSocketSend(lua_State *L) {
  WebSocketConn **udata = luaL_checkudata(L, 1, WS_CONN_MT);
  WebSocketConn *conn = *udata;

  if (!conn) {
    lua_pushnil(L);
    lua_pushstring(L, "connection closed");
    return 2;
  }

  size_t len;
  const uint8_t *data = (const uint8_t *)luaL_checklstring(L, 2, &len);

  char *err = NULL;
  if (WsSend(conn, data, len, &err) != 0) {
    lua_pushnil(L);
    lua_pushstring(L, err ? err : "send failed");
    free(err);
    return 2;
  }

  lua_pushboolean(L, 1);
  return 1;
}

// conn:close()
static int LuaWebSocketClose(lua_State *L) {
  WebSocketConn **udata = luaL_checkudata(L, 1, WS_CONN_MT);
  WebSocketConn *conn = *udata;

  if (conn) {
    WsClose(conn);
    *udata = NULL;
  }

  return 0;
}

// __gc metamethod
static int LuaWebSocketGc(lua_State *L) {
  return LuaWebSocketClose(L);
}

// connection methods
static const luaL_Reg ws_conn_methods[] = {
  {"recv", LuaWebSocketRecv},
  {"send", LuaWebSocketSend},
  {"close", LuaWebSocketClose},
  {NULL, NULL}
};

// module functions
static const luaL_Reg ws_funcs[] = {
  {"connect", LuaWebSocketConnect},
  {NULL, NULL}
};

// module initialization
int luaopen_websocket(lua_State *L) {
  // create metatable for WebSocketConn
  luaL_newmetatable(L, WS_CONN_MT);
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  lua_pushcfunction(L, LuaWebSocketGc);
  lua_setfield(L, -2, "__gc");
  luaL_setfuncs(L, ws_conn_methods, 0);
  lua_pop(L, 1);

  // create module table
  lua_newtable(L);
  luaL_setfuncs(L, ws_funcs, 0);

  return 1;
}
