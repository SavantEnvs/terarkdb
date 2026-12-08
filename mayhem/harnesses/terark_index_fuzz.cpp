// Fuzz terark-zip's index loader, TerarkIndex::LoadMemory (src/terark/idx/terark_zip_index.cpp),
// which TerarkZipTableReader::Open (table/terark_zip_table_reader.cc) calls on the index section of
// every TerarkZipTable SST. It checks the footer CRC, dispatches on the footer's class name to the
// registered prefix/suffix combination (NestLoudsTrie, crit-bit trie, ascending/non-descending uint
// prefixes, fixed/variable-length suffixes) and maps its sections. When it loads, this harness walks
// the index the way the table reader does: an iterator in caller-provided storage (NewIterator with a
// buffer, as terark_zip_table_reader.cc does), SeekToFirst and up to 64 Next(), SeekToLast/Prev, a
// Seek, Find and DictRank of a key taken from the input, and MinKey/MaxKey.
// The input is copied into a 64-byte-aligned buffer, as a mmap'ed SST section would be.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <memory>
#include <terark/entropy/entropy_base.hpp>
#include <terark/idx/terark_zip_index.hpp>
#include <terark/valvec.hpp>

using namespace terark;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  void* mem = nullptr;
  if (posix_memalign(&mem, 64, size ? size : 1) != 0) return 0;
  memcpy(mem, data, size);
  const fstring in((const char*)mem, size);
  // The probe key: the first up-to-16 bytes of the input (the index image itself).
  const fstring probe = in.substr(0, size < 16 ? size : 16);
  try {
    std::unique_ptr<TerarkIndex> idx = TerarkIndex::LoadMemory(in);
    if (idx) {
      TerarkContext ctx;
      idx->NumKeys();
      idx->TotalKeySize();
      valvec<byte_t> key;
      idx->MinKey(&key, &ctx);
      idx->MaxKey(&key, &ctx);
      idx->Find(probe, &ctx);
      idx->DictRank(probe, &ctx);
      valvec<byte_t> storage;
      TerarkIndex::Iterator* it = idx->NewIterator(&storage, &ctx);
      size_t n = 0;
      for (bool ok = it->SeekToFirst(); ok && n < 64; ok = it->Next(), n++) {
        it->key();
        it->DictRank();
      }
      n = 0;
      for (bool ok = it->SeekToLast(); ok && n < 64; ok = it->Prev(), n++) it->key();
      if (it->Seek(probe)) it->key();
      it->~Iterator();
    }
  } catch (const std::exception&) {
    // LoadMemory reports a bad size, CRC, checksum or class name by throwing.
  }
  free(mem);
  return 0;
}
