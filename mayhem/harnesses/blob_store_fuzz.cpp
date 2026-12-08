// Fuzz terark-zip's blob store loader, AbstractBlobStore::load_from_user_memory
// (src/terark/zbs/abstract_blob_store.cpp; the one-argument overload is an upstream TODO stub that
// returns NULL, so the (data, Dictionary) overload is used), which TerarkZipTable's reader calls on the value
// section of a TerarkZipTable SST. It dispatches on the file header's class name to every blob
// store format (Plain, ZipOffset, MixedLen, EntropyZip -> the Huffman decoder, DictZip,
// NestLoudsTrie, ZeroLength, ...), then this harness reads back up to 64 records.
// The input is copied into a 64-byte-aligned buffer, as a mmap'ed file would be.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <memory>
#include <terark/valvec.hpp>
#include <terark/zbs/abstract_blob_store.hpp>

using namespace terark;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  void* mem = nullptr;
  if (posix_memalign(&mem, 64, size ? size : 1) != 0) return 0;
  memcpy(mem, data, size);
  try {
    std::unique_ptr<AbstractBlobStore> bs(
        AbstractBlobStore::load_from_user_memory(fstring((const char*)mem, size), AbstractBlobStore::Dictionary()));
    if (bs) {
      size_t n = bs->num_records();
      valvec<byte_t> rec;
      for (size_t i = 0; i < n && i < 64; i++) {
        rec.erase_all();
        bs->get_record_append(i, &rec);
      }
      bs->total_data_size();
    }
  } catch (const std::exception&) {
    // load_from_user_memory reports a bad header or checksum by throwing.
  }
  free(mem);
  return 0;
}
