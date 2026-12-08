// Fuzz RocksDB's WriteBatch decoder (db/write_batch.cc). A WriteBatch's wire form is what every WAL
// record holds and what DB recovery hands to WriteBatch::Iterate (db_impl_open.cc RecoverLogFiles:
// WriteBatchInternal::SetContents + InsertInto, which iterates the batch). The harness builds the
// batch from the raw bytes (WriteBatch(std::string rep), the public constructor for a serialized
// batch), reads its header fields and iterates every record, touching each key and value.
#include <stdint.h>
#include <string>
#include "rocksdb/write_batch.h"
#include "rocksdb/slice.h"

using namespace TERARKDB_NAMESPACE;

namespace {
struct Touch : public WriteBatch::Handler {
  uint64_t sum = 0;
  void eat(const Slice& s) {
    for (size_t i = 0; i < s.size(); i++) sum += static_cast<unsigned char>(s.data()[i]);
  }
  Status PutCF(uint32_t cf, const Slice& k, const Slice& v) override { sum += cf; eat(k); eat(v); return Status::OK(); }
  Status DeleteCF(uint32_t cf, const Slice& k) override { sum += cf; eat(k); return Status::OK(); }
  Status SingleDeleteCF(uint32_t cf, const Slice& k) override { sum += cf; eat(k); return Status::OK(); }
  Status DeleteRangeCF(uint32_t cf, const Slice& b, const Slice& e) override { sum += cf; eat(b); eat(e); return Status::OK(); }
  Status MergeCF(uint32_t cf, const Slice& k, const Slice& v) override { sum += cf; eat(k); eat(v); return Status::OK(); }
  void LogData(const Slice& blob) override { eat(blob); }
  Status MarkBeginPrepare(bool) override { return Status::OK(); }
  Status MarkEndPrepare(const Slice& xid) override { eat(xid); return Status::OK(); }
  Status MarkNoop(bool) override { return Status::OK(); }
  Status MarkRollback(const Slice& xid) override { eat(xid); return Status::OK(); }
  Status MarkCommit(const Slice& xid) override { eat(xid); return Status::OK(); }
};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  WriteBatch batch(std::string(reinterpret_cast<const char*>(data), size));
  Touch h;
  Status s = batch.Iterate(&h);
  if (s.ok()) {
    h.sum += batch.Count() + batch.HasPut() + batch.HasDelete() + batch.HasMerge() +
             batch.HasDeleteRange() + batch.HasSingleDelete();
  }
  volatile uint64_t sink = h.sum;
  (void)sink;
  return 0;
}
