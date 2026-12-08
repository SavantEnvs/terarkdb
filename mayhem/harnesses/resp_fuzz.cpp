// Fuzz the console server's RESP (Redis protocol) request parser, utilities/console/resp_machine.cc,
// driven exactly the way server.cc's ReadFromClient drives it: every chunk read from the client
// socket is appended to the connection's input buffer, then RespMachine::Input is called on the
// unconsumed tail until it needs more bytes (kProcess), completes a request (kSuccess: the argv
// is handed to the executor, the machine is Reset and the buffer shifted) or fails (the
// connection is closed). Byte 0 of the input is the socket read size (0 = everything at once).
#include <stdint.h>
#include <stdlib.h>
#include <string>
#include "utilities/console/resp_machine.h"

static const size_t kMaxInputBuffer = 10485760;  // server.cc

static size_t consume_argv(const RespMachine& m) {
  // Stand-in for executor->Submit: read every argument and build the reply header.
  std::string reply;
  RespMachine::AppendArrayLength(&reply, static_cast<long long>(m.GetArgv().size()));
  size_t total = 0;
  for (const auto& a : m.GetArgv()) {
    RespMachine::AppendBulkString(&reply, a);
    total += a.size();
  }
  return total + reply.size();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  const size_t chunk = data[0] ? data[0] : size;
  const char* p = reinterpret_cast<const char*>(data + 1);
  size_t left = size - 1;
  RespMachine m;
  std::string in;
  size_t consumed = 0;
  volatile size_t sink = 0;
  while (left > 0) {
    size_t nread = left < chunk ? left : chunk;
    in.append(p, nread);
    p += nread;
    left -= nread;
    if (in.size() > kMaxInputBuffer) return 0;
    bool closed = false;
    while (consumed < in.size()) {
      size_t n = m.Input(in.data() + consumed, in.size() - consumed);
      consumed += n;
      RespMachine::State st = m.GetState();
      if (st == RespMachine::kSuccess) {
        if (n == 0) abort();  // server.cc asserts this
        sink += consume_argv(m);
        m.Reset();
        in.assign(&in[consumed], &in[in.size()]);
        consumed = 0;
      } else if (st == RespMachine::kProcess) {
        break;
      } else {
        closed = true;
        break;
      }
    }
    if (closed) break;
  }
  return 0;
}
