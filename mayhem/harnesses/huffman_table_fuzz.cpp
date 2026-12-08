// Fuzz terark-zip's Huffman decoders on untrusted tables (src/terark/entropy/huffman_encoding.cpp):
// Huffman::decoder / decoder_o1 built from serialized table bytes, then decoding the bytes that follow
// the table. EntropyZipBlobStore and DictZipBlobStore construct these decoders from the table stored
// in a TerarkZipTable SST (entropy_zip_blob_store.cpp, dict_zip_blob_store.cpp), so the table and
// data are file contents. terark-blob-store reaches the same code only after a blob store's header,
// checksum and offsets parse; this target feeds the table directly.
// Input: <mode byte><table length, 2 bytes little-endian><table><data>. The stores keep the table's
// length next to it (EntropyZipBlobStore's tableBytes) and hand the decoder exactly the table, which
// matters: a compressed order-1 table (first byte 255) is decoded to its end.
//   mode bit 0 = 0: order-0 decoder(table), then decode(data) and bitwise_decode(data).
//   mode bit 0 = 1: order-1 decoder_o1(table), then decode_x1/x2/x4/x8(data) (bits 3-4 pick the width).
// The table and the data are each copied into a heap buffer of exactly their size, so a read past
// either is caught.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <memory>
#include <terark/entropy/huffman_encoding.hpp>

using namespace terark;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Every caller passes a non-empty table: the stores read the table version byte first, and
  // decoder::init / decoder_o1::init dereference it unconditionally. An input with no table byte is
  // not a table.
  if (size < 3) return -1;
  const uint8_t sel = data[0];
  const unsigned width = (sel >> 3) & 3;
  const size_t tlen = data[1] | (size_t(data[2]) << 8);
  if (tlen == 0 || tlen > size - 3) return -1;
  const size_t dlen = size - 3 - tlen;
  std::unique_ptr<byte_t[]> tbuf(new byte_t[tlen]);
  memcpy(tbuf.get(), data + 3, tlen);
  std::unique_ptr<byte_t[]> dbuf(new byte_t[dlen ? dlen : 1]);
  memcpy(dbuf.get(), data + 3 + tlen, dlen);
  const fstring table((const char*)tbuf.get(), tlen);
  const fstring rest((const char*)dbuf.get(), dlen);
  TerarkContext ctx;
  valvec<byte_t> rec;
  if ((sel & 1) == 0) {
    std::unique_ptr<Huffman::decoder> d(new Huffman::decoder(table));
    d->decode(rest, &rec, &ctx);
    rec.clear();
    d->bitwise_decode(EntropyBytesToBits(rest), &rec, &ctx);
  } else {
    std::unique_ptr<Huffman::decoder_o1> d(new Huffman::decoder_o1(table));
    switch (width) {
      case 0: d->decode_x1(rest, &rec, &ctx); break;
      case 1: d->decode_x2(rest, &rec, &ctx); break;
      case 2: d->decode_x4(rest, &rec, &ctx); break;
      default: d->decode_x8(rest, &rec, &ctx); break;
    }
  }
  return 0;
}
