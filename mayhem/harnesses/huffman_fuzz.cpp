// Fuzz terark-zip's Huffman entropy coder (src/terark/entropy/huffman_encoding.cpp), the coder
// EntropyZipBlobStore uses for TerarkZipTable values.
// Bit 0 of byte 0 picks the mode, the rest is the payload:
//   mode 0: order-0 round trip (histogram -> encoder -> encode / bitwise_encode -> decoder), as
//           EntropyZipBlobStore's builder does; a decode that differs from the input aborts.
//   mode 1: order-1 round trip with encode_x1/x2/x4/x8 (bits 3-4 of byte 0 pick the width).
// Untrusted tables (decoder / decoder_o1 built from file bytes) are fuzzed through the
// terark-blob-store target, which loads EntropyZipBlobStore files.
#include <stdint.h>
#include <stdlib.h>
#include <memory>
#include <terark/entropy/huffman_encoding.hpp>

using namespace terark;

static bool same(const valvec<byte_t>& rec, fstring in) {
  return rec.size() == in.size() && fstring(rec.data(), rec.size()) == in;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  const uint8_t sel = data[0];
  const unsigned width = (sel >> 3) & 3;
  fstring in(reinterpret_cast<const char*>(data + 1), size - 1);
  TerarkContext ctx;
  valvec<byte_t> rec;
  switch (sel & 1) {
    case 0: {
      freq_hist h;
      h.add_record(in);
      h.finish();
      if (h.histogram().o0_size >= Huffman::NORMALISE) h.normalise(Huffman::NORMALISE);
      Huffman::encoder e(h.histogram());
      auto enc = e.encode(in, &ctx);
      Huffman::decoder d(fstring(e.table().data(), e.table().size()));
      if (!d.decode(enc.data, &rec, &ctx) || !same(rec, in)) abort();
      auto bits = e.bitwise_encode(in, &ctx);
      rec.clear();
      if (!d.bitwise_decode(bits, &rec, &ctx) || !same(rec, in)) abort();
      break;
    }
    default: {
      freq_hist_o1 h;
      h.add_record(in);
      h.finish();
      h.normalise(Huffman::NORMALISE);
      std::unique_ptr<Huffman::encoder_o1> e(new Huffman::encoder_o1(h.histogram()));
      std::unique_ptr<Huffman::decoder_o1> d(
          new Huffman::decoder_o1(fstring(e->table().data(), e->table().size())));
      bool ok = false;
      switch (width) {
        case 0: { auto x = e->encode_x1(in, &ctx); ok = d->decode_x1(x.data, &rec, &ctx); break; }
        case 1: { auto x = e->encode_x2(in, &ctx); ok = d->decode_x2(x.data, &rec, &ctx); break; }
        case 2: { auto x = e->encode_x4(in, &ctx); ok = d->decode_x4(x.data, &rec, &ctx); break; }
        default: { auto x = e->encode_x8(in, &ctx); ok = d->decode_x8(x.data, &rec, &ctx); break; }
      }
      if (!ok || !same(rec, in)) abort();
      break;
    }
  }
  return 0;
}
