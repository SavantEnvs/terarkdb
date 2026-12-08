// Fuzz TerarkDB's DB recovery: DB::OpenForReadOnly on a scratch DB directory whose MANIFEST
// (db/version_set.cc VersionSet::Recover: log::Reader + VersionEdit::DecodeFrom) and WAL
// (db/db_impl_open.cc RecoverLogFiles: log::Reader + WriteBatch replay into the memtable) come from
// the input. Then, if it opens, every key of the default column family is read back.
// Input layout: <u32 LE manifest length><MANIFEST-000001 bytes><000003.log bytes>; CURRENT names
// MANIFEST-000001 (written by the harness: it is a one-line pointer, not parsed data).
// State: the directory is created once per process and emptied before every input.
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <memory>
#include <string>
#include "rocksdb/db.h"
#include "rocksdb/env.h"
#include "rocksdb/iterator.h"
#include "rocksdb/options.h"

using namespace TERARKDB_NAMESPACE;

namespace {
struct QuietLogger : public Logger {
  using Logger::Logv;
  void Logv(const char*, va_list) override {}
};

void WriteFile(const std::string& path, const char* p, size_t n) {
  FILE* f = fopen(path.c_str(), "wb");
  if (!f) abort();
  if (n && fwrite(p, 1, n, f) != n) abort();
  fclose(f);
}

void EmptyDir(const std::string& dir) {
  DIR* d = opendir(dir.c_str());
  if (!d) abort();
  while (struct dirent* e = readdir(d)) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    unlink((dir + "/" + e->d_name).c_str());
  }
  closedir(d);
}

std::string ScratchDir() {
  const char* t = getenv("TMPDIR");
  std::string buf = std::string(t && *t ? t : "/tmp") + "/db-open-XXXXXX";
  if (!mkdtemp(&buf[0])) abort();
  return buf;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return -1;
  static const std::string dir = ScratchDir();
  uint32_t mlen = data[0] | (data[1] << 8) | (data[2] << 16) | (uint32_t(data[3]) << 24);
  const char* p = reinterpret_cast<const char*>(data + 4);
  size_t left = size - 4;
  if (mlen > left) mlen = static_cast<uint32_t>(left);
  EmptyDir(dir);
  WriteFile(dir + "/CURRENT", "MANIFEST-000001\n", 16);
  WriteFile(dir + "/MANIFEST-000001", p, mlen);
  WriteFile(dir + "/000003.log", p + mlen, left - mlen);

  Options options;
  options.info_log = std::make_shared<QuietLogger>();
  options.create_if_missing = false;
  options.max_open_files = 16;
  DB* raw = nullptr;
  Status s = DB::OpenForReadOnly(options, dir, &raw);
  if (s.ok() && raw) {
    std::unique_ptr<DB> db(raw);
    std::unique_ptr<Iterator> it(db->NewIterator(ReadOptions()));
    uint64_t sum = 0;
    int n = 0;
    for (it->SeekToFirst(); it->Valid() && n < 256; it->Next(), n++) sum += it->key().size() + it->value().size();
    volatile uint64_t sink = sum;
    (void)sink;
  }
  return 0;
}
