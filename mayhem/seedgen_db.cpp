// Seed generator for sst-reader, db-open and write-batch (not built by build.sh; run by hand):
//   clang++ -std=c++14 -include cstdint $(CXX_DEFINES/CXX_INCLUDES of mayhem/build/test-cmake) \
//     mayhem/seedgen_db.cpp <libterarkdb + terark-zip + codec libs, as build.sh's DB_LIBS> -o seedgen_db
//   ./seedgen_db <scratch dir> <sst seed dir> <db-open seed dir> <write-batch seed dir>
// Writes real files with TerarkDB's own writers: BlockBasedTable SSTs (SstFileWriter), the MANIFEST
// and WAL of a small DB (db-open layout: u32 LE manifest length, manifest, log) and WriteBatch reps.
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <fstream>
#include <sstream>
#include "rocksdb/db.h"
#include "rocksdb/filter_policy.h"
#include "rocksdb/options.h"
#include "rocksdb/sst_file_writer.h"
#include "rocksdb/table.h"
#include "rocksdb/write_batch.h"

using namespace TERARKDB_NAMESPACE;

static std::string Slurp(const std::string& p) {
  std::ifstream f(p, std::ios::binary);
  std::stringstream ss; ss << f.rdbuf(); return ss.str();
}
static void Spit(const std::string& p, const std::string& d) {
  std::ofstream f(p, std::ios::binary); f << d;
}
static void Check(const Status& s) { if (!s.ok()) { fprintf(stderr, "%s\n", s.ToString().c_str()); exit(1); } }

int main(int argc, char** argv) {
  if (argc != 5) { fprintf(stderr, "usage: %s scratch sstdir dbdir wbdir\n", argv[0]); return 2; }
  std::string scratch = argv[1], sst = argv[2], dbd = argv[3], wbd = argv[4];
  // SSTs: plain and with a bloom filter / no compression variants.
  for (int v = 0; v < 3; v++) {
    Options o;
    BlockBasedTableOptions t;
    if (v == 1) t.filter_policy.reset(NewBloomFilterPolicy(10, false));
    if (v == 2) { t.block_size = 64; o.compression = kNoCompression; }
    o.table_factory.reset(NewBlockBasedTableFactory(t));
    SstFileWriter w(EnvOptions(), o);
    std::string path = scratch + "/s" + std::to_string(v) + ".sst";
    Check(w.Open(path));
    for (int i = 0; i < 20 + v * 10; i++) {
      char k[32], val[32];
      snprintf(k, sizeof k, "key%04d", i); snprintf(val, sizeof val, "value-%d-%d", v, i);
      Check(w.Put(k, val));
    }
    Check(w.Finish());
    Spit(sst + "/block_based_" + std::to_string(v) + ".sst", Slurp(path));
  }
  // db-open: a DB with a few writes, left un-flushed so its WAL holds them.
  for (int v = 0; v < 2; v++) {
    std::string dir = scratch + "/db" + std::to_string(v);
    Options o; o.create_if_missing = true;
    DB* db = nullptr;
    Check(DB::Open(o, dir, &db));
    for (int i = 0; i < 5 + v * 5; i++) Check(db->Put(WriteOptions(), "k" + std::to_string(i), "v" + std::to_string(i)));
    if (v == 1) { Check(db->Delete(WriteOptions(), "k1")); Check(db->SingleDelete(WriteOptions(), "k2")); }
    delete db;  // close without flush (no memtable flush on close when WAL is on)
    std::string cur = Slurp(dir + "/CURRENT");
    std::string man = Slurp(dir + "/" + cur.substr(0, cur.find('\n')));
    // The log: the newest *.log file. RocksDB numbers it right after the manifest of a fresh DB.
    std::string log;
    for (int n = 1; n < 20 && log.empty(); n++) {
      char name[32]; snprintf(name, sizeof name, "/%06d.log", n);
      log = Slurp(dir + name);
    }
    uint32_t ml = man.size();
    std::string seed(reinterpret_cast<const char*>(&ml), 4);
    Spit(dbd + "/db_" + std::to_string(v), seed + man + log);
  }
  // write-batch reps.
  {
    WriteBatch b; b.Put("a", "1"); b.Put("bb", "22"); b.Delete("a");
    Spit(wbd + "/put_delete", b.Data());
    WriteBatch c; c.Merge("m", "x"); c.SingleDelete("s"); c.DeleteRange("a", "z"); c.PutLogData("blob");
    Spit(wbd + "/merge_range_log", c.Data());
  }
  return 0;
}
