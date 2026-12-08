// Known-answer oracle for mayhem/test.sh, built with normal flags: Huffman order-0 and order-1
// (x1/x2/x4/x8) round trips over fixed records, printing the encoded size, a checksum of the
// encoded bytes and the decoded record; and the console's RESP parser over fixed requests,
// printing the parsed argv. test.sh diffs the output against known values.
#include <stdint.h>
#include <stdio.h>
#include <memory>
#include <string>
#include <terark/entropy/huffman_encoding.hpp>
#include "utilities/console/resp_machine.h"

using namespace terark;

static uint32_t fnv(fstring s) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < s.size(); i++) h = (h ^ (uint8_t)s[i]) * 16777619u;
  return h;
}

static void huff_o0(const std::string& raw) {
  TerarkContext ctx;
  freq_hist h;
  h.add_record(raw);
  h.finish();
  if (h.histogram().o0_size >= Huffman::NORMALISE) h.normalise(Huffman::NORMALISE);
  Huffman::encoder e(h.histogram());
  auto enc = e.encode(raw, &ctx);
  Huffman::decoder d(fstring(e.table().data(), e.table().size()));
  valvec<byte_t> rec;
  bool ok = d.decode(enc.data, &rec, &ctx);
  printf("o0 %zu %08x %d [%.*s]\n", enc.data.size(), fnv(enc.data), ok, (int)rec.size(),
         (const char*)rec.data());
}

static void huff_o1(const std::string& raw) {
  TerarkContext ctx;
  freq_hist_o1 h;
  h.add_record(raw);
  h.finish();
  h.normalise(Huffman::NORMALISE);
  std::unique_ptr<Huffman::encoder_o1> e(new Huffman::encoder_o1(h.histogram()));
  std::unique_ptr<Huffman::decoder_o1> d(
      new Huffman::decoder_o1(fstring(e->table().data(), e->table().size())));
  for (int w = 0; w < 4; w++) {
    valvec<byte_t> rec;
    EntropyBytes x;
    bool ok;
    switch (w) {
      case 0: x = e->encode_x1(raw, &ctx); ok = d->decode_x1(x.data, &rec, &ctx); break;
      case 1: x = e->encode_x2(raw, &ctx); ok = d->decode_x2(x.data, &rec, &ctx); break;
      case 2: x = e->encode_x4(raw, &ctx); ok = d->decode_x4(x.data, &rec, &ctx); break;
      default: x = e->encode_x8(raw, &ctx); ok = d->decode_x8(x.data, &rec, &ctx); break;
    }
    printf("o1x%d %zu %08x %d [%.*s]\n", 1 << w, x.data.size(), fnv(x.data), ok,
           (int)rec.size(), (const char*)rec.data());
  }
}

static void resp(const std::string& req) {
  RespMachine m;
  size_t n = m.Input(req.data(), req.size());
  printf("resp %zu %d", n, (int)m.GetState());
  for (const auto& a : m.GetArgv()) printf(" <%.*s>", (int)a.size(), a.data());
  printf("\n");
}

int main() {
  huff_o0("000000000000000000000000000000000000000000000000000000000000000");
  huff_o0("the quick brown fox jumps over the lazy dog");
  huff_o1("abracadabra abracadabra abracadabra");
  huff_o1("TerarkDB is a RocksDB replacement with optimized tail latency");
  resp("*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n");
  resp("GET some key\r\n");
  resp("*2\r\n$3\r\nGET\r\n");
  resp("*x\r\n");
  return 0;
}
