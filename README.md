# Ghoti.io HTTP

Read and write HTTP/1.1, HTTP/2 and WebSocket traffic. The library never touches
a socket: you hand it the bytes that arrived, and it tells you what they mean and
gives you the bytes to send. That lets it work with any network code you already
have, on the client side or the server side.

It is written in C17, works from C++, and is part of the
[Ghoti.io suite](https://github.com/Ghoti-io/suite).

> This library is the message layer. It does not open connections, encrypt them,
> route requests or keep cookies. If you want a server that is ready to run, use
> [Ghoti.io HTTP Server](https://github.com/Ghoti-io/http-server), which is built
> on this library.

**Contents:** [A first look](#a-first-look) · [Get it](#get-it) · [What's in the box](#whats-in-the-box) · [More examples](#more-examples) · [Good to know](#good-to-know) · [Learn more](#learn-more) · [Platforms](#platforms-and-status) · [Working on HTTP](#working-on-http)

## A first look

This program, `greet.c`, reads a request that arrives in two pieces, and writes
the answer.

```c
#include <ghoti.io/http/http.h>
#include <stdio.h>
#include <string.h>

// Build a small response and print the bytes a server would send.
static GHTTP_Result answer(GHTTP_Response * response, GHTTP_Buffer * out) {
  const char * text = "Hello!\n";
  char length[24];
  snprintf(length, sizeof length, "%zu", strlen(text));

  GHTTP_Headers * headers = ghttp_response_headers(response);
  GHTTP_Result r = ghttp_response_set_status(response, 200, "OK");
  if (r == GHTTP_OK) {
    r = ghttp_headers_add(headers, "Content-Type", "text/plain");
  }
  if (r == GHTTP_OK) {
    r = ghttp_headers_add(headers, "Content-Length", length);
  }
  if (r == GHTTP_OK) {
    r = ghttp_write_response_head(out, response);
  }
  if (r == GHTTP_OK) {
    r = ghttp_buffer_append(out, text, strlen(text));
  }
  if (r == GHTTP_OK) {
    printf("--- reply ---\n");
    fwrite(ghttp_buffer_data(out), 1, ghttp_buffer_size(out), stdout);
  }
  return r;
}

int main(void) {
  // What might come from a socket, cut in an awkward place.
  const char * arrived[] = {
      "POST /greet?lang=en HTTP/1.1\r\nHost: exam",
      "ple.com\r\nContent-Length: 5\r\n\r\nworld",
  };
  GHTTP_Parser * parser = NULL;
  GHTTP_Response * response = NULL;
  GHTTP_Buffer * out = NULL;

  // NULL twice: the default limits and the default allocator.
  GHTTP_Result r = ghttp_parser_create(GHTTP_PARSE_REQUEST, NULL, NULL, &parser);
  if (r == GHTTP_OK) {
    r = ghttp_response_create(NULL, &response);
  }
  if (r == GHTTP_OK) {
    r = ghttp_buffer_create(NULL, &out);
  }

  for (size_t i = 0; r == GHTTP_OK && i < 2; i++) {
    const char * data = arrived[i];
    size_t left = strlen(data);
    GHTTP_Event event = GHTTP_EVENT_NEED_MORE;
    do {
      size_t used = 0;
      r = ghttp_parser_feed(parser, data, left, &used, &event);
      if (r != GHTTP_OK) {
        break;
      }
      data += used;
      left -= used;

      if (event == GHTTP_EVENT_HEAD) {
        const GHTTP_Request * request = ghttp_parser_request(parser);
        printf("%s %s\n", ghttp_request_method(request),
            ghttp_request_target(request));
      }
      else if (event == GHTTP_EVENT_BODY) {
        const void * body;
        size_t length;
        ghttp_parser_body(parser, &body, &length);
        printf("body: %.*s\n", (int)length, (const char *)body);
      }
      else if (event == GHTTP_EVENT_END) {
        r = answer(response, out);
      }
    } while (r == GHTTP_OK && event != GHTTP_EVENT_NEED_MORE);
  }

  if (r != GHTTP_OK) {
    fprintf(stderr, "failed: %s\n", ghttp_result_string(r));
  }
  ghttp_buffer_destroy(out);
  ghttp_response_destroy(response);
  ghttp_parser_destroy(parser);
  return r == GHTTP_OK ? 0 : 1;
}
```

It prints:

```
POST /greet?lang=en
body: world
--- reply ---
HTTP/1.1 200 OK
Content-Type: text/plain
Content-Length: 7

Hello!
```

## Get it

HTTP comes with the Ghoti.io suite. Follow the
[suite's instructions](https://github.com/Ghoti-io/suite) to build and install
the libraries, then compile your program with:

```bash
cc -o greet greet.c $(pkg-config --cflags --libs ghoti.io-http-0)
```

The suite's "Use a library in your program" section covers the setup this
command needs.

## What's in the box

`#include <ghoti.io/http/http.h>` brings in everything. You can also include
only the header you need.

**HTTP/1.1**

| I want to... | Header | Start with |
| --- | --- | --- |
| Read requests or responses | [`parser.h`](include/ghoti.io/http/parser.h) | `ghttp_parser_create()`, `ghttp_parser_feed()` |
| Write a request or a response | [`writer.h`](include/ghoti.io/http/writer.h) | `ghttp_write_request_head()`, `ghttp_write_response_head()` |
| Send a body whose length I don't know yet | [`writer.h`](include/ghoti.io/http/writer.h) | `ghttp_write_chunk()`, `ghttp_write_chunked_end()` |

**Both versions**

| I want to... | Header | Start with |
| --- | --- | --- |
| Look at or build a request | [`request.h`](include/ghoti.io/http/request.h) | `ghttp_request_create()`, `ghttp_request_target_split()` |
| Look at or build a response | [`response.h`](include/ghoti.io/http/response.h) | `ghttp_response_create()`, `ghttp_response_set_status()` |
| Find or add a header | [`headers.h`](include/ghoti.io/http/headers.h) | `ghttp_headers_find()`, `ghttp_headers_add()` |
| Check a field or a length before I send it | [`rules.h`](include/ghoti.io/http/rules.h) | `ghttp_field_is_sendable()`, `ghttp_sent_length_start()` |
| Change how much a peer may send | [`core.h`](include/ghoti.io/http/core.h) | `ghttp_limits_default()` |

**HTTP/2**

| I want to... | Header | Start with |
| --- | --- | --- |
| Run one end of a connection | [`h2conn.h`](include/ghoti.io/http/h2conn.h) | `ghttp_h2_conn_create()`, `ghttp_h2_conn_feed()`, `ghttp_h2_conn_output()` |
| Compress and expand headers on their own | [`hpack.h`](include/ghoti.io/http/hpack.h) | `ghttp_hpack_encode()`, `ghttp_hpack_decode()` |
| Read and write single frames | [`h2frame.h`](include/ghoti.io/http/h2frame.h) | see the header |

**WebSocket**

| I want to... | Header | Start with |
| --- | --- | --- |
| Accept or ask for a WebSocket | [`ws_handshake.h`](include/ghoti.io/http/ws_handshake.h) | `ghttp_ws_server_handshake()`, `ghttp_ws_client_handshake_create()` |
| Exchange messages | [`ws_conn.h`](include/ghoti.io/http/ws_conn.h) | `ghttp_ws_conn_create()`, `ghttp_ws_conn_feed()`, `ghttp_ws_conn_send_message()` |
| Have pings, time limits and the closing handshake done for you | [`ws_session.h`](include/ghoti.io/http/ws_session.h) | `ghttp_ws_session_create()`, `ghttp_ws_session_feed()`, `ghttp_ws_session_take()` |
| Carry a WebSocket over HTTP/2 | [`ws_h2.h`](include/ghoti.io/http/ws_h2.h) | `ghttp_ws_h2_create()` |

## More examples

### An HTTP/2 request and its answer

An HTTP/2 connection is an object at each end. You feed it what arrived, act on
the events, and send whatever it has waiting. Here both ends are in one program,
and `carry()` stands in for the network.

```c
#include <ghoti.io/http/http.h>
#include <stdio.h>

static GHTTP_Result reply(GHTTP_H2Conn * server, uint32_t stream) {
  GHTTP_Response * response = NULL;
  size_t taken;
  GHTTP_Result r = ghttp_response_create(NULL, &response);
  if (r == GHTTP_OK) {
    r = ghttp_response_set_status(response, 200, NULL);
  }
  if (r == GHTTP_OK) {
    r = ghttp_h2_conn_send_response(server, stream, response, 0);
  }
  if (r == GHTTP_OK) {
    r = ghttp_h2_conn_send_data(server, stream, "Hello!", 6, 1, &taken);
  }
  ghttp_response_destroy(response);
  return r;
}

// Take what `from` wants to send, give it to `to`, and act on the events.
static GHTTP_Result carry(GHTTP_H2Conn * from, GHTTP_H2Conn * to) {
  size_t length, at = 0;
  const uint8_t * bytes = ghttp_h2_conn_output(from, &length);
  GHTTP_H2Event event;
  do {
    size_t used = 0;
    GHTTP_Result r = ghttp_h2_conn_feed(to, bytes + at, length - at, &used, &event);
    if (r != GHTTP_OK) {
      return r;
    }
    at += used;

    if (event.type == GHTTP_H2_EVENT_HEADERS
        && ghttp_h2_conn_role(to) == GHTTP_H2_SERVER) {
      const GHTTP_Request * request = ghttp_h2_conn_request(to);
      printf("server: %s %s\n", ghttp_request_method(request),
          ghttp_request_target(request));
      r = reply(to, event.stream_id);
      if (r != GHTTP_OK) {
        return r;
      }
    }
    else if (event.type == GHTTP_H2_EVENT_HEADERS) {
      printf("client: status %d\n",
          ghttp_response_status(ghttp_h2_conn_response(to)));
    }
    else if (event.type == GHTTP_H2_EVENT_DATA) {
      printf("client: %.*s\n", (int)event.data_len, (const char *)event.data);
    }
  } while (event.type != GHTTP_H2_EVENT_NEED_MORE);
  ghttp_h2_conn_output_consume(from, length);
  return GHTTP_OK;
}

int main(void) {
  GHTTP_H2Conn * client = NULL;
  GHTTP_H2Conn * server = NULL;
  GHTTP_Request * request = NULL;
  uint32_t stream;

  GHTTP_Result r = ghttp_h2_conn_create(NULL, GHTTP_H2_CLIENT, NULL, &client);
  if (r == GHTTP_OK) {
    r = ghttp_h2_conn_create(NULL, GHTTP_H2_SERVER, NULL, &server);
  }
  if (r == GHTTP_OK) {
    r = ghttp_request_create(NULL, &request);
  }
  if (r == GHTTP_OK) {
    r = ghttp_request_set_target(request, "/greet");
  }
  if (r == GHTTP_OK) {
    r = ghttp_headers_add(ghttp_request_headers(request), "Host", "example.com");
  }
  if (r == GHTTP_OK) {
    r = ghttp_h2_conn_send_request(client, request, "https", 1, &stream);
  }

  // Carry bytes both ways until neither end has anything to send.
  while (r == GHTTP_OK
      && (ghttp_h2_conn_output_size(client) || ghttp_h2_conn_output_size(server))) {
    r = carry(client, server);
    if (r == GHTTP_OK) {
      r = carry(server, client);
    }
  }

  if (r != GHTTP_OK) {
    fprintf(stderr, "failed: %s\n", ghttp_result_string(r));
  }
  ghttp_request_destroy(request);
  ghttp_h2_conn_destroy(server);
  ghttp_h2_conn_destroy(client);
  return r == GHTTP_OK ? 0 : 1;
}
```

It prints:

```
server: GET /greet
client: status 200
client: Hello!
```

When `ghttp_h2_conn_feed()` fails on a real connection, it has already queued the
message that tells the peer why. Send the output one last time, then close.

### A WebSocket echo

A WebSocket starts as an HTTP request. Once the server accepts it, both sides
exchange messages through a `GHTTP_WsConn`. This program is again both ends at
once.

```c
#include <ghoti.io/http/http.h>
#include <stdio.h>

// Agree to talk WebSocket, and create a connection for each end.
static GHTTP_Result open_both(GHTTP_WsConn ** client, GHTTP_WsConn ** server) {
  GHTTP_Request * request = NULL;
  GHTTP_Response * response = NULL;
  GHTTP_WsClientHandshake * handshake = NULL;
  GHTTP_WsServerResult at_server;
  GHTTP_WsClientResult at_client;
  GHTTP_WsClientOptions options;
  ghttp_ws_client_options_default(&options);
  options.host = "example.com";
  options.target = "/chat";

  GHTTP_Result r = ghttp_request_create(NULL, &request);
  if (r == GHTTP_OK) {
    r = ghttp_response_create(NULL, &response);
  }
  if (r == GHTTP_OK) {
    r = ghttp_ws_client_handshake_create(NULL, &options, request, &handshake);
  }
  // On a real connection the request and the response are written with writer.h
  // and read with parser.h. Here they are handed over directly.
  if (r == GHTTP_OK) {
    r = ghttp_ws_server_handshake(request, NULL, response, &at_server);
  }
  if (r == GHTTP_OK) {
    r = ghttp_ws_client_handshake_finish(handshake, response, &at_client);
  }
  if (r == GHTTP_OK && !(at_server.accepted && at_client.accepted)) {
    r = GHTTP_ERR_CORRUPT;
  }
  if (r == GHTTP_OK) {
    r = ghttp_ws_conn_create(
        NULL, GHTTP_WS_CLIENT, NULL, &at_client.negotiated, client);
  }
  if (r == GHTTP_OK) {
    r = ghttp_ws_conn_create(
        NULL, GHTTP_WS_SERVER, NULL, &at_server.negotiated, server);
  }
  ghttp_ws_client_handshake_destroy(handshake);
  ghttp_response_destroy(response);
  ghttp_request_destroy(request);
  return r;
}

// Take what `from` wants to send and give it to `to`. The server echoes.
static GHTTP_Result carry(GHTTP_WsConn * from, GHTTP_WsConn * to, int echo) {
  size_t length, at = 0;
  const uint8_t * bytes = ghttp_ws_conn_output(from, &length);
  GHTTP_WsEvent event;
  do {
    size_t used = 0;
    GHTTP_Result r = ghttp_ws_conn_feed(to, bytes + at, length - at, &used, &event);
    if (r != GHTTP_OK) {
      return r;
    }
    at += used;
    if (event.type == GHTTP_WS_EVENT_TEXT) {
      printf("%s got: %.*s\n", echo ? "server" : "client", (int)event.data_len,
          (const char *)event.data);
      if (echo) {
        r = ghttp_ws_conn_send_message(
            to, GHTTP_WS_MESSAGE_TEXT, event.data, event.data_len);
        if (r != GHTTP_OK) {
          return r;
        }
      }
    }
  } while (event.type != GHTTP_WS_EVENT_NEED_MORE);
  ghttp_ws_conn_output_consume(from, length);
  return GHTTP_OK;
}

int main(void) {
  GHTTP_WsConn * client = NULL;
  GHTTP_WsConn * server = NULL;

  GHTTP_Result r = open_both(&client, &server);
  if (r == GHTTP_OK) {
    r = ghttp_ws_conn_send_message(client, GHTTP_WS_MESSAGE_TEXT, "hello", 5);
  }
  if (r == GHTTP_OK) {
    r = carry(client, server, 1);
  }
  if (r == GHTTP_OK) {
    r = carry(server, client, 0);
  }

  if (r != GHTTP_OK) {
    fprintf(stderr, "failed: %s\n", ghttp_result_string(r));
  }
  ghttp_ws_conn_destroy(server);
  ghttp_ws_conn_destroy(client);
  return r == GHTTP_OK ? 0 : 1;
}
```

It prints:

```
server got: hello
client got: hello
```

[`examples/echo.c`](examples/echo.c) is an HTTP/1.1 example with a chunked body.

## Good to know

- **Keep feeding until you get `NEED_MORE`.** Each call reports one event and says
  how many bytes it used. Call again with the rest. The events mean the same
  thing however the bytes were cut up, but body data may come in several pieces.
- **An error ends the connection.** After any error except
  `GHTTP_ERR_INVALID`, which means a bad argument, the parser keeps returning the
  same error. Close the connection. HTTP/2 also has errors that end only one
  stream, and those come as events.
- **Tell the parser when the peer closes.** Some HTTP/1.1 responses end when the
  connection does. `ghttp_parser_finish()` tells a complete one from one that was
  cut short.
- **A client must say what it asked.** The answer to a `HEAD` request has no body,
  whatever its headers say. Call `ghttp_parser_expect_response_to("HEAD")` first,
  with the parser as its first argument.
- **Copy what you want to keep.** Body and message data is only valid until the
  next call that feeds the same object.
- **It is strict on purpose.** A message that two programs could read differently
  is refused, such as one with both `Content-Length` and `Transfer-Encoding`.
  Lines must end in CRLF; a bare LF is refused.
- **Everything a peer sends has a limit.** By default an HTTP/1.1 message may have
  64 KiB of headers, 100 header fields and a 16 MiB body. HTTP/2 and WebSocket
  have limits of their own, also with 16 MiB for a body or a message. A limit of
  0 means none is allowed, not "unlimited". After `GHTTP_ERR_LIMIT`,
  `ghttp_parser_limit_part()` says what was too big, so a server can choose
  between 413, 414, 431 and 501.
- **HTTP/2 and WebSocket connections need a clock.** Some limits count frames for
  each 10 seconds. Call `ghttp_h2_conn_tick()` or `ghttp_ws_conn_tick()` with the
  time as you go. Without it the counts never start again, and a long connection
  ends up refused. A WebSocket session (`ws_session.h`) does this for you, and tells
  you when to call it next.
- **Send HTTP/2 data in a loop.** `ghttp_h2_conn_send_data()` takes only as much
  as the peer has room for. Offer the rest after a `WINDOW_UPDATE` event.
- **Check the `Origin` of a WebSocket request.** Any website can make a visitor's
  browser connect to your server with that visitor's cookies. The handshake gives
  you `origin` in its result, but accepting it is your decision.
- **Compression is off for WebSockets** until you set `enable_deflate`. Compressed
  bodies in HTTP (`Content-Encoding`) are passed through as they are.
- **The writer checks heads, not bodies.** It refuses a header that could smuggle
  in a second one, but it cannot tell whether the body you send matches the
  `Content-Length` you wrote.
- **Data can be wiped from memory.** Received data is kept only in memory from the
  allocator you pass, and copies on the stack are overwritten before a call
  returns. The default allocator clears what it frees, so nothing of it is left
  behind once the objects are destroyed. To skip that cost, pass cutil's
  `gcu_allocator_default()`.
  [`allocator.h`](include/ghoti.io/http/allocator.h) has the details.
- **Use an object from one thread at a time.**

## Learn more

- [HTTP/1.1](documentation/rfc9112.md): every rule that is enforced, what is
  left to you, and which status fits each limit.
- [HTTP/2](documentation/rfc9113.md) and its
  [header compression](documentation/hpack.md).
- [WebSocket](documentation/rfc6455.md) and its
  [message compression](documentation/permessage-deflate.md).
- [Design](documentation/design.md): what a server needs from this library, and
  why each part has the shape it has.

For the full reference, run `make docs` and open `docs/html/index.html`.

## Platforms and status

HTTP has not had its first release, so its API can still change. Its answers are
compared with several other implementations, among them llhttp, nghttp2 and Go's.

Not included:

- HTTP/3.
- HTTP/2 server push, stream priorities, and the `Upgrade: h2c` way of starting.
  Priority information is accepted and ignored.
- Decoding or normalizing the request target. You get it as it was sent, split
  into path and query if you ask.

| Platform | State |
| --- | --- |
| Linux | The main platform, tested with every change |
| Windows | Cross-built and tested under Wine; not tested on a real Windows machine |
| macOS | Has build support, but has never been run there |

## Working on HTTP

HTTP needs [CUtil](https://github.com/Ghoti-io/cutil) (memory allocation),
[Security](https://github.com/Ghoti-io/security) (SHA-1 and random numbers, for
WebSockets) and [Compress](https://github.com/Ghoti-io/compress) (for compressed
WebSocket messages). The suite installs them for you. The tests also need
[GoogleTest](https://github.com/google/googletest), Python 3, and Podman or
Docker.

From the directory that holds `suite/` and `libs/`, after a local install:

```bash
export PKG_CONFIG_PATH="$PWD/.local/share/pkgconfig"
make -C libs/http oracle-build
make -C libs/http test PREFIX="$PWD/.local"
```

`oracle-build` makes the container image with the other implementations. It runs
the `docker` command, which Podman can also provide. You need the image once, and
`make test` fails without it.

| Command | What it does |
| --- | --- |
| `make test` | Runs the tests, the comparison with other implementations, and a check that the tests catch planted bugs |
| `make test-asan` | Runs the tests with memory and undefined-behavior checks |
| `make test-valgrind` | Runs the tests under Valgrind |
| `make check-oracle` | Runs only the comparison |
| `make coverage` | Reports how much of the code the tests reach |
| `make fuzz` | Builds and runs the fuzzers (needs Clang) |
| `make help` | Lists everything else |

[Development](documentation/development.md) describes the source layout and the
checks.

## License

LGPL-3.0-only. See [COPYING.LESSER](COPYING.LESSER) for the license, and
[COPYING](COPYING) for the GPL text it is written as additional permissions
on top of.

Contributions are not being accepted at this time; see
[CONTRIBUTING.md](CONTRIBUTING.md) for what is useful instead.
