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
#include <stdbool.h>
#include "libc/testlib/testlib.h"
#include "libc/str/str.h"
#include "libc/mem/mem.h"
#include "libc/sock/sock.h"
#include "libc/calls/calls.h"
#include "libc/sysv/consts/af.h"
#include "libc/sysv/consts/sock.h"
#include "libc/thread/thread.h"
#include "libc/stdio/stdio.h"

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

// frame encoding/decoding
#define WS_OP_TEXT 0x1
#define WS_OP_CLOSE 0x8
#define WS_OP_PING 0x9
#define WS_OP_PONG 0xA

int WsSendFrame(uint8_t *out, size_t *out_len, const uint8_t *data, size_t len, uint8_t opcode, uint32_t mask);
int WsRecvFrame(const uint8_t *in, size_t in_len, uint8_t **data, size_t *len, uint8_t *opcode, bool *fin);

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

TEST(websocket, encodeBasicTextFrame) {
  uint8_t frame[256];
  size_t frame_len;
  const char *msg = "Hello";
  uint32_t mask = 0x12345678;

  int rc = WsSendFrame(frame, &frame_len, (uint8_t*)msg, 5, WS_OP_TEXT, mask);

  ASSERT_EQ(0, rc);

  // frame structure: [header1][header2][mask:4bytes][masked_payload:5bytes]
  // total: 2 + 4 + 5 = 11 bytes
  ASSERT_EQ(11, frame_len);

  // byte 0: FIN=1, RSV=0, OPCODE=0x1 -> 0x81
  ASSERT_EQ(0x81, frame[0]);

  // byte 1: MASK=1, LEN=5 -> 0x85
  ASSERT_EQ(0x85, frame[1]);

  // bytes 2-5: masking key
  ASSERT_EQ(0x78, frame[2]);  // little-endian: LSB first
  ASSERT_EQ(0x56, frame[3]);
  ASSERT_EQ(0x34, frame[4]);
  ASSERT_EQ(0x12, frame[5]);

  // bytes 6-10: masked payload
  // unmask to verify correct payload
  uint8_t payload[5];
  memcpy(payload, frame + 6, 5);
  WsMaskPayload(payload, 5, mask);

  ASSERT_EQ('H', payload[0]);
  ASSERT_EQ('e', payload[1]);
  ASSERT_EQ('l', payload[2]);
  ASSERT_EQ('l', payload[3]);
  ASSERT_EQ('o', payload[4]);
}

TEST(websocket, encodeExtendedLength126) {
  uint8_t frame[512];
  size_t frame_len;
  uint8_t data[200];
  uint32_t mask = 0xAABBCCDD;

  // fill data with a pattern
  for (int i = 0; i < 200; i++) {
    data[i] = i & 0xFF;
  }

  int rc = WsSendFrame(frame, &frame_len, data, 200, WS_OP_TEXT, mask);

  ASSERT_EQ(0, rc);

  // frame structure: [header1][header2:126][ext_len:2bytes][mask:4bytes][payload:200bytes]
  // total: 2 + 2 + 4 + 200 = 208 bytes
  ASSERT_EQ(208, frame_len);

  // byte 0: FIN=1, RSV=0, OPCODE=0x1 -> 0x81
  ASSERT_EQ(0x81, frame[0]);

  // byte 1: MASK=1, LEN=126 -> 0xFE
  ASSERT_EQ(0xFE, frame[1]);

  // bytes 2-3: extended length (200 in big-endian)
  ASSERT_EQ(0x00, frame[2]);
  ASSERT_EQ(0xC8, frame[3]);

  // bytes 4-7: masking key
  ASSERT_EQ(0xDD, frame[4]);  // little-endian
  ASSERT_EQ(0xCC, frame[5]);
  ASSERT_EQ(0xBB, frame[6]);
  ASSERT_EQ(0xAA, frame[7]);

  // verify first few bytes of payload unmask correctly
  uint8_t payload[200];
  memcpy(payload, frame + 8, 200);
  WsMaskPayload(payload, 200, mask);

  ASSERT_EQ(0, payload[0]);
  ASSERT_EQ(1, payload[1]);
  ASSERT_EQ(2, payload[2]);
  ASSERT_EQ(199, payload[199]);
}

TEST(websocket, decodeBasicTextFrame) {
  // create a server->client frame (unmasked): "Hello"
  // byte 0: FIN=1, RSV=0, OPCODE=0x1 -> 0x81
  // byte 1: MASK=0, LEN=5 -> 0x05
  // bytes 2-6: "Hello"
  uint8_t frame[] = {0x81, 0x05, 'H', 'e', 'l', 'l', 'o'};

  uint8_t *data = NULL;
  size_t len;
  uint8_t opcode;
  bool fin;

  int rc = WsRecvFrame(frame, sizeof(frame), &data, &len, &opcode, &fin);

  ASSERT_EQ(0, rc);
  ASSERT_TRUE(fin);
  ASSERT_EQ(WS_OP_TEXT, opcode);
  ASSERT_EQ(5, len);
  ASSERT_NE(NULL, data);

  ASSERT_EQ('H', data[0]);
  ASSERT_EQ('e', data[1]);
  ASSERT_EQ('l', data[2]);
  ASSERT_EQ('l', data[3]);
  ASSERT_EQ('o', data[4]);

  free(data);
}

TEST(websocket, encodeCloseFrame) {
  uint8_t frame[256];
  size_t frame_len;
  uint32_t mask = 0x11223344;

  // close frames typically have empty payload
  int rc = WsSendFrame(frame, &frame_len, NULL, 0, WS_OP_CLOSE, mask);

  ASSERT_EQ(0, rc);

  // frame structure: [header1][header2][mask:4bytes]
  // total: 2 + 4 = 6 bytes
  ASSERT_EQ(6, frame_len);

  // byte 0: FIN=1, RSV=0, OPCODE=0x8 -> 0x88
  ASSERT_EQ(0x88, frame[0]);

  // byte 1: MASK=1, LEN=0 -> 0x80
  ASSERT_EQ(0x80, frame[1]);
}

TEST(websocket, decodePingFrame) {
  // ping frame from server (unmasked), empty payload
  // byte 0: FIN=1, RSV=0, OPCODE=0x9 -> 0x89
  // byte 1: MASK=0, LEN=0 -> 0x00
  uint8_t frame[] = {0x89, 0x00};

  uint8_t *data = NULL;
  size_t len;
  uint8_t opcode;
  bool fin;

  int rc = WsRecvFrame(frame, sizeof(frame), &data, &len, &opcode, &fin);

  ASSERT_EQ(0, rc);
  ASSERT_TRUE(fin);
  ASSERT_EQ(WS_OP_PING, opcode);
  ASSERT_EQ(0, len);
  ASSERT_NE(NULL, data);  // even empty frames allocate

  free(data);
}

TEST(websocket, encodePongFrame) {
  uint8_t frame[256];
  size_t frame_len;
  const char *payload = "echo";
  uint32_t mask = 0xAABBCCDD;

  // pong frames echo back the ping payload
  int rc = WsSendFrame(frame, &frame_len, (uint8_t*)payload, 4, WS_OP_PONG, mask);

  ASSERT_EQ(0, rc);

  // frame structure: [header1][header2][mask:4bytes][payload:4bytes]
  // total: 2 + 4 + 4 = 10 bytes
  ASSERT_EQ(10, frame_len);

  // byte 0: FIN=1, RSV=0, OPCODE=0xA -> 0x8A
  ASSERT_EQ(0x8A, frame[0]);

  // byte 1: MASK=1, LEN=4 -> 0x84
  ASSERT_EQ(0x84, frame[1]);

  // verify payload unmasked correctly
  uint8_t unmasked[4];
  memcpy(unmasked, frame + 6, 4);
  WsMaskPayload(unmasked, 4, mask);

  ASSERT_EQ('e', unmasked[0]);
  ASSERT_EQ('c', unmasked[1]);
  ASSERT_EQ('h', unmasked[2]);
  ASSERT_EQ('o', unmasked[3]);
}

TEST(websocket, decodeExtendedLength126) {
  // create a server->client frame (unmasked) with 200 byte payload
  // byte 0: FIN=1, RSV=0, OPCODE=0x1 -> 0x81
  // byte 1: MASK=0, LEN=126 -> 0x7E
  // bytes 2-3: 200 in big-endian -> 0x00, 0xC8
  // bytes 4+: 200 bytes of data
  uint8_t frame[256];
  frame[0] = 0x81;
  frame[1] = 0x7E;
  frame[2] = 0x00;
  frame[3] = 0xC8;  // 200 in hex

  // fill payload with pattern
  for (int i = 0; i < 200; i++) {
    frame[4 + i] = i & 0xFF;
  }

  uint8_t *data = NULL;
  size_t len;
  uint8_t opcode;
  bool fin;

  int rc = WsRecvFrame(frame, 4 + 200, &data, &len, &opcode, &fin);

  ASSERT_EQ(0, rc);
  ASSERT_TRUE(fin);
  ASSERT_EQ(WS_OP_TEXT, opcode);
  ASSERT_EQ(200, len);
  ASSERT_NE(NULL, data);

  // verify payload pattern
  ASSERT_EQ(0, data[0]);
  ASSERT_EQ(1, data[1]);
  ASSERT_EQ(2, data[2]);
  ASSERT_EQ(199, data[199]);

  free(data);
}

TEST(websocket, decodeExtendedLength127) {
  // create a server->client frame (unmasked) with 70000 byte payload
  // byte 0: FIN=1, RSV=0, OPCODE=0x1 -> 0x81
  // byte 1: MASK=0, LEN=127 -> 0x7F
  // bytes 2-9: 70000 in big-endian (0x00000000 00011170)
  // bytes 10+: 70000 bytes of data
  size_t payload_size = 70000;
  uint8_t *frame = malloc(10 + payload_size);

  frame[0] = 0x81;
  frame[1] = 0x7F;
  // 70000 = 0x11170 in hex
  frame[2] = 0x00;
  frame[3] = 0x00;
  frame[4] = 0x00;
  frame[5] = 0x00;
  frame[6] = 0x00;
  frame[7] = 0x01;
  frame[8] = 0x11;
  frame[9] = 0x70;

  // fill payload with pattern
  for (size_t i = 0; i < payload_size; i++) {
    frame[10 + i] = i & 0xFF;
  }

  uint8_t *data = NULL;
  size_t len;
  uint8_t opcode;
  bool fin;

  int rc = WsRecvFrame(frame, 10 + payload_size, &data, &len, &opcode, &fin);

  ASSERT_EQ(0, rc);
  ASSERT_TRUE(fin);
  ASSERT_EQ(WS_OP_TEXT, opcode);
  ASSERT_EQ(payload_size, len);
  ASSERT_NE(NULL, data);

  // verify payload pattern
  ASSERT_EQ(0, data[0]);
  ASSERT_EQ(1, data[1]);
  ASSERT_EQ(255, data[255]);
  ASSERT_EQ(0, data[256]);  // wraps around
  ASSERT_EQ((70000 - 1) & 0xFF, data[payload_size - 1]);

  free(data);
  free(frame);
}

TEST(websocket, decodeErrorTruncatedHeader) {
  // frame with only 1 byte (need at least 2 for header)
  uint8_t frame[] = {0x81};

  uint8_t *data = NULL;
  size_t len;
  uint8_t opcode;
  bool fin;

  int rc = WsRecvFrame(frame, sizeof(frame), &data, &len, &opcode, &fin);

  // should fail due to insufficient data
  ASSERT_EQ(-1, rc);
}

TEST(websocket, decodeErrorTruncatedPayload) {
  // header says payload is 10 bytes, but only 5 provided
  // byte 0: FIN=1, RSV=0, OPCODE=0x1 -> 0x81
  // byte 1: MASK=0, LEN=10 -> 0x0A
  // bytes 2-6: only 5 bytes of the promised 10
  uint8_t frame[] = {0x81, 0x0A, 'a', 'b', 'c', 'd', 'e'};

  uint8_t *data = NULL;
  size_t len;
  uint8_t opcode;
  bool fin;

  int rc = WsRecvFrame(frame, sizeof(frame), &data, &len, &opcode, &fin);

  // should fail due to insufficient payload data
  ASSERT_EQ(-1, rc);
}

TEST(websocket, decodeErrorTruncatedExtendedLength) {
  // header says LEN=126 (2-byte extended length follows), but missing those bytes
  // byte 0: FIN=1, RSV=0, OPCODE=0x1 -> 0x81
  // byte 1: MASK=0, LEN=126 -> 0x7E
  // bytes 2-3: MISSING (should have 2-byte length)
  uint8_t frame[] = {0x81, 0x7E};

  uint8_t *data = NULL;
  size_t len;
  uint8_t opcode;
  bool fin;

  int rc = WsRecvFrame(frame, sizeof(frame), &data, &len, &opcode, &fin);

  // should fail due to missing extended length field
  ASSERT_EQ(-1, rc);
}

// I/O helpers test
typedef struct {
  int fd;
  bool using_tls;
  void *ssl;
  void *ssl_config;
  bool closed;
  uint8_t *msg_buf;
  size_t msg_buf_size;
  size_t msg_buf_used;
  bool in_fragment;
} WebSocketConn;

ssize_t WsRead(WebSocketConn *conn, void *buf, size_t len);
ssize_t WsWrite(WebSocketConn *conn, const void *buf, size_t len);

TEST(websocket, wsReadComplete) {
  // test that WsRead ensures complete reads even with partial data
  int fds[2];
  ASSERT_SYS(0, 0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));

  WebSocketConn conn = {.fd = fds[0], .using_tls = false, .closed = false};

  // write test data from the other end
  const char *test_data = "Hello, WebSocket!";
  size_t test_len = strlen(test_data);
  ASSERT_SYS(0, test_len, write(fds[1], test_data, test_len));

  // read it back through WsRead
  char buf[100];
  ssize_t n = WsRead(&conn, buf, test_len);

  ASSERT_EQ(test_len, n);
  ASSERT_EQ(0, memcmp(buf, test_data, test_len));

  close(fds[0]);
  close(fds[1]);
}

TEST(websocket, wsWriteComplete) {
  // test that WsWrite ensures complete writes
  int fds[2];
  ASSERT_SYS(0, 0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));

  WebSocketConn conn = {.fd = fds[0], .using_tls = false, .closed = false};

  // write test data through WsWrite
  const char *test_data = "WebSocket write test";
  size_t test_len = strlen(test_data);
  ssize_t n = WsWrite(&conn, test_data, test_len);

  ASSERT_EQ(test_len, n);

  // read it back from the other end
  char buf[100];
  ASSERT_SYS(0, test_len, read(fds[1], buf, test_len));
  ASSERT_EQ(0, memcmp(buf, test_data, test_len));

  close(fds[0]);
  close(fds[1]);
}

// connect test
int WsConnect(const char *url, int timeout_ms, WebSocketConn **out, char **err);

// handshake test
int WsHandshake(WebSocketConn *conn, const char *host, const char *path, char **err);

static void *handshake_server_thread(void *arg) {
  int fd = *(int*)arg;

  // read the upgrade request
  char request[4096];
  ssize_t n = read(fd, request, sizeof(request) - 1);
  if (n <= 0) return NULL;
  request[n] = '\0';

  // verify the request looks correct
  if (!strstr(request, "GET /test HTTP/1.1")) return NULL;
  if (!strstr(request, "Host: example.com")) return NULL;
  if (!strstr(request, "Upgrade: websocket")) return NULL;
  if (!strstr(request, "Connection: Upgrade")) return NULL;
  if (!strstr(request, "Sec-WebSocket-Version: 13")) return NULL;

  // extract the Sec-WebSocket-Key
  const char *key_header = "Sec-WebSocket-Key: ";
  char *key_start = strstr(request, key_header);
  if (!key_start) return NULL;
  key_start += strlen(key_header);
  char *key_end = strstr(key_start, "\r\n");
  if (!key_end) return NULL;

  size_t key_len = key_end - key_start;
  if (key_len > 64) return NULL;  // sanity check
  char key[65];
  memcpy(key, key_start, key_len);
  key[key_len] = '\0';

  // compute the accept value (key is max 24 chars base64, guid is 36 chars)
  char combined[128];
  snprintf(combined, sizeof(combined), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);

  uint8_t hash[20];
  extern int mbedtls_sha1_ret(const unsigned char *, size_t, unsigned char *);
  mbedtls_sha1_ret((uint8_t*)combined, strlen(combined), hash);

  extern char *EncodeBase64(const void *, size_t, size_t *);
  size_t accept_len;
  char *accept = EncodeBase64(hash, 20, &accept_len);
  if (!accept) return NULL;

  // send valid 101 response
  char response[1024];
  snprintf(response, sizeof(response),
    "HTTP/1.1 101 Switching Protocols\r\n"
    "Upgrade: websocket\r\n"
    "Connection: Upgrade\r\n"
    "Sec-WebSocket-Accept: %s\r\n"
    "\r\n",
    accept);

  write(fd, response, strlen(response));
  free(accept);
  return NULL;
}

TEST(websocket, handshakeSuccess) {
  // create a socketpair to simulate client-server communication
  int fds[2];
  ASSERT_SYS(0, 0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));

  WebSocketConn conn = {.fd = fds[0], .using_tls = false, .closed = false};

  // spawn a thread to act as the server
  pthread_t server_thread;
  int server_fd = fds[1];
  pthread_create(&server_thread, NULL, handshake_server_thread, &server_fd);

  // perform handshake from client side
  char *err = NULL;
  int rc = WsHandshake(&conn, "example.com", "/test", &err);

  pthread_join(server_thread, NULL);

  ASSERT_EQ(0, rc);
  ASSERT_EQ(NULL, err);

  close(fds[0]);
  close(fds[1]);
}

TEST(websocket, connectInvalidUrl) {
  WebSocketConn *conn = NULL;
  char *err = NULL;
  int rc = WsConnect("http://example.com", 5000, &conn, &err);

  ASSERT_EQ(-1, rc);
  ASSERT_EQ(NULL, conn);
  ASSERT_NE(NULL, err);
  free(err);
}

// message-level functions
int WsSend(WebSocketConn *conn, const uint8_t *data, size_t len, char **err);
int WsRecv(WebSocketConn *conn, uint8_t **data, size_t *len, char **err);

TEST(websocket, wsSendBasicText) {
  // create socketpair to test sending
  int fds[2];
  ASSERT_SYS(0, 0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));

  WebSocketConn conn = {.fd = fds[0], .using_tls = false, .closed = false};

  // send a text message
  const char *msg = "Hello";
  char *err = NULL;
  int rc = WsSend(&conn, (uint8_t*)msg, strlen(msg), &err);

  ASSERT_EQ(0, rc);
  ASSERT_EQ(NULL, err);

  // read the frame from the other end and verify structure
  uint8_t frame[256];
  ssize_t n = read(fds[1], frame, sizeof(frame));

  // should have at least: 2 byte header + 4 byte mask + 5 byte payload = 11 bytes
  ASSERT_EQ(11, n);

  // byte 0: FIN=1, RSV=0, OPCODE=0x1 -> 0x81
  ASSERT_EQ(0x81, frame[0]);

  // byte 1: MASK=1, LEN=5 -> 0x85
  ASSERT_EQ(0x85, frame[1]);

  // bytes 2-5: masking key (4 random bytes)
  uint32_t mask;
  memcpy(&mask, frame + 2, 4);

  // bytes 6-10: masked payload
  uint8_t payload[5];
  memcpy(payload, frame + 6, 5);
  WsMaskPayload(payload, 5, mask);

  // verify payload is "Hello"
  ASSERT_EQ('H', payload[0]);
  ASSERT_EQ('e', payload[1]);
  ASSERT_EQ('l', payload[2]);
  ASSERT_EQ('l', payload[3]);
  ASSERT_EQ('o', payload[4]);

  close(fds[0]);
  close(fds[1]);
}

TEST(websocket, wsRecvBasicText) {
  // create socketpair to test receiving
  int fds[2];
  ASSERT_SYS(0, 0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));

  WebSocketConn conn = {.fd = fds[0], .using_tls = false, .closed = false};

  // simulate server sending a text frame (unmasked)
  // "Hello" text frame: FIN=1, OPCODE=0x1, LEN=5, no mask
  uint8_t frame[] = {0x81, 0x05, 'H', 'e', 'l', 'l', 'o'};
  ASSERT_SYS(0, sizeof(frame), write(fds[1], frame, sizeof(frame)));

  // receive the message
  uint8_t *data = NULL;
  size_t len;
  char *err = NULL;
  int rc = WsRecv(&conn, &data, &len, &err);

  ASSERT_EQ(0, rc);
  ASSERT_EQ(NULL, err);
  ASSERT_NE(NULL, data);
  ASSERT_EQ(5, len);

  // verify the message content
  ASSERT_EQ('H', data[0]);
  ASSERT_EQ('e', data[1]);
  ASSERT_EQ('l', data[2]);
  ASSERT_EQ('l', data[3]);
  ASSERT_EQ('o', data[4]);

  free(data);
  close(fds[0]);
  close(fds[1]);
}

TEST(websocket, wsRecvPingAutoPong) {
  // create socketpair to test ping/pong
  int fds[2];
  ASSERT_SYS(0, 0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));

  WebSocketConn conn = {.fd = fds[0], .using_tls = false, .closed = false};

  // send ping frame (unmasked) followed by text frame
  // ping: FIN=1, OPCODE=0x9, LEN=4, "test"
  // text: FIN=1, OPCODE=0x1, LEN=2, "ok"
  uint8_t frames[] = {
    0x89, 0x04, 't', 'e', 's', 't',  // ping
    0x81, 0x02, 'o', 'k'              // text
  };
  ASSERT_SYS(0, sizeof(frames), write(fds[1], frames, sizeof(frames)));

  // receive should skip ping and return text
  uint8_t *data = NULL;
  size_t len;
  char *err = NULL;
  int rc = WsRecv(&conn, &data, &len, &err);

  ASSERT_EQ(0, rc);
  ASSERT_EQ(2, len);
  ASSERT_EQ('o', data[0]);
  ASSERT_EQ('k', data[1]);

  // verify pong was sent back (read from other end)
  uint8_t pong_header[2];
  ssize_t n = read(fds[1], pong_header, 2);
  ASSERT_EQ(2, n);
  ASSERT_EQ(0x8A, pong_header[0]);  // FIN=1, OPCODE=0xA (pong)
  ASSERT_EQ(0x84, pong_header[1]);  // MASK=1, LEN=4

  free(data);
  close(fds[0]);
  close(fds[1]);
}

TEST(websocket, wsRecvCloseFrame) {
  int fds[2];
  ASSERT_SYS(0, 0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));

  WebSocketConn conn = {.fd = fds[0], .using_tls = false, .closed = false};

  // send close frame (unmasked, empty payload)
  // close: FIN=1, OPCODE=0x8, LEN=0
  uint8_t frame[] = {0x88, 0x00};
  ASSERT_SYS(0, sizeof(frame), write(fds[1], frame, sizeof(frame)));

  // receive should fail with "connection closed"
  uint8_t *data = NULL;
  size_t len;
  char *err = NULL;
  int rc = WsRecv(&conn, &data, &len, &err);

  ASSERT_EQ(-1, rc);
  ASSERT_NE(NULL, err);
  ASSERT_TRUE(strstr(err, "closed") != NULL);
  ASSERT_TRUE(conn.closed);

  free(err);
  close(fds[0]);
  close(fds[1]);
}

TEST(websocket, wsRecvFragmentedMessage) {
  int fds[2];
  ASSERT_SYS(0, 0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));

  WebSocketConn conn = {
    .fd = fds[0],
    .using_tls = false,
    .closed = false,
    .msg_buf = NULL,
    .msg_buf_size = 0,
    .msg_buf_used = 0,
    .in_fragment = false
  };

  // send fragmented message: "Hello" + "World"
  // frame 1: FIN=0, OPCODE=0x1 (text), LEN=5, "Hello"
  // frame 2: FIN=1, OPCODE=0x0 (continuation), LEN=5, "World"
  uint8_t frames[] = {
    0x01, 0x05, 'H', 'e', 'l', 'l', 'o',  // first fragment
    0x80, 0x05, 'W', 'o', 'r', 'l', 'd'   // final fragment
  };
  ASSERT_SYS(0, sizeof(frames), write(fds[1], frames, sizeof(frames)));

  // receive should assemble and return complete message
  uint8_t *data = NULL;
  size_t len;
  char *err = NULL;
  int rc = WsRecv(&conn, &data, &len, &err);

  ASSERT_EQ(0, rc);
  ASSERT_EQ(10, len);
  ASSERT_EQ('H', data[0]);
  ASSERT_EQ('e', data[1]);
  ASSERT_EQ('l', data[2]);
  ASSERT_EQ('l', data[3]);
  ASSERT_EQ('o', data[4]);
  ASSERT_EQ('W', data[5]);
  ASSERT_EQ('o', data[6]);
  ASSERT_EQ('r', data[7]);
  ASSERT_EQ('l', data[8]);
  ASSERT_EQ('d', data[9]);

  free(data);
  free(conn.msg_buf);
  close(fds[0]);
  close(fds[1]);
}
