// Fuzz RocksDB/TerarkDB's SST table readers through the public SstFileReader (table/sst_file_reader.cc):
// the input is written to a scratch file, opened, iterated and checksum-verified, the way sst_dump
// and external SST ingestion read a file the process did not write. Each input is read twice:
//   1. with the default BlockBasedTable factory (block_based_table_reader.cc: footer, metaindex,
//      properties, index and filter blocks, data blocks);
//   2. with the TerarkZipTable factory (table/terark_zip_table_reader.cc: TerarkIndex + blob stores),
//      falling back to BlockBasedTable for a non-TerarkZip magic number, as TerarkDB configures it.
// State: the scratch file is rewritten per input and removed afterwards; the table factories (and
// the block cache the BlockBasedTable factory owns) are created per input; nothing else is kept.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <memory>
#include <string>
#include "rocksdb/env.h"
#include "rocksdb/iterator.h"
#include "rocksdb/options.h"
#include "rocksdb/sst_file_reader.h"
#include "rocksdb/table.h"
#include "rocksdb/table_properties.h"
#include "table/terark_zip_table.h"

using namespace TERARKDB_NAMESPACE;

namespace {
struct QuietLogger : public Logger {
  using Logger::Logv;
  void Logv(const char*, va_list) override {}
};

void ReadOnce(const std::string& path, std::shared_ptr<TableFactory> factory) {
  Options options;
  options.info_log = std::make_shared<QuietLogger>();
  options.table_factory = factory;
  SstFileReader reader(options);
  if (!reader.Open(path).ok()) return;
  auto props = reader.GetTableProperties();
  uint64_t sum = props ? props->num_entries + props->data_size : 0;
  ReadOptions ro;
  ro.verify_checksums = true;
  std::unique_ptr<Iterator> it(reader.NewIterator(ro));
  int n = 0;
  for (it->SeekToFirst(); it->Valid() && n < 256; it->Next(), n++) {
    sum += it->key().size();
    sum += it->value().size();
  }
  if (it->status().ok()) {
    for (it->SeekToLast(); it->Valid() && n < 512; it->Prev(), n++) sum += it->key().size();
  }
  reader.VerifyChecksum();
  volatile uint64_t sink = sum;
  (void)sink;
}

std::string ScratchPath() {
  const char* t = getenv("TMPDIR");
  // mkstemps keeps the ".sst" suffix, so the file it creates is the scratch file itself.
  std::string buf = std::string(t && *t ? t : "/tmp") + "/sst-reader-XXXXXX.sst";
  int fd = mkstemps(&buf[0], 4);
  if (fd < 0) abort();
  close(fd);
  return buf;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static const std::string path = ScratchPath();
  // Both factories are built per input: the BlockBasedTable factory owns an LRU block cache, and
  // TerarkZipTableFactory keeps per-factory state, so a shared factory would carry blocks from
  // earlier inputs into later ones.
  std::shared_ptr<TableFactory> block_based(NewBlockBasedTableFactory());
  std::shared_ptr<TableFactory> terark_zip(
      NewTerarkZipTableFactory(TerarkZipTableOptions(), block_based));
  FILE* f = fopen(path.c_str(), "wb");
  if (!f) abort();
  if (size && fwrite(data, 1, size, f) != size) abort();
  fclose(f);
  ReadOnce(path, block_based);
  ReadOnce(path, terark_zip);
  unlink(path.c_str());
  return 0;
}
