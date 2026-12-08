// Seed generator (not part of the build). With terark-zip's own builders it writes:
//   <blobdir>/<format>   small blob stores of several formats  -> mayhem/terark-blob-store/testsuite/
//   <indexdir>/<name>    TerarkIndex images (TerarkIndex::Factory::Build + SaveMmap, as
//                        TerarkZipTableBuilder does) over several key shapes -> mayhem/terark-index/testsuite/
//   <huffdir>/<name>     <mode byte><table length LE16><Huffman table><encoded record> inputs for terark-huffman-table
//                        -> mayhem/terark-huffman-table/testsuite/
// Usage: seedgen <blobdir> <indexdir> <huffdir>. To regenerate, compile terark-zip's sources
// (mayhem/build/tz-{cxx,c}.list) WITHOUT sanitizers (the builder trips UBSan, StreamBuffer.hpp:254),
// link this file against them plus the boost fiber/context libraries and -laio, and run it.
#include <stdio.h>
#include <string>
#include <vector>
#include <terark/entropy/entropy_base.hpp>
#include <terark/zbs/entropy_zip_blob_store.hpp>
#include <terark/zbs/plain_blob_store.hpp>
#include <terark/zbs/zip_offset_blob_store.hpp>
#include <terark/zbs/mixed_len_blob_store.hpp>
#include <terark/entropy/huffman_encoding.hpp>
#include <terark/idx/terark_zip_index.hpp>
#include <algorithm>
#include <memory>

using namespace terark;

namespace {
struct VecKeyReader : TerarkKeyReader {
  const std::vector<std::string>& keys;
  size_t i = 0;
  explicit VecKeyReader(const std::vector<std::string>& k) : keys(k) {}
  fstring next() override { return keys[i++]; }
  void rewind() override { i = 0; }
};

// The KeyStat TerarkZipTableBuilder::RangeStatus::AddKey accumulates, for sorted keys.
TerarkIndex::KeyStat key_stat(const std::vector<std::string>& keys) {
  TerarkIndex::KeyStat ks;
  ks.minKey.assign(fstring(keys.front()));
  ks.maxKey.assign(fstring(keys.back()));
  size_t prev = 0;
  for (size_t k = 0; k < keys.size(); k++) {
    const std::string& key = keys[k];
    size_t same = 0;
    if (k > 0) {
      const std::string& p = keys[k - 1];
      while (same < key.size() && same < p.size() && key[same] == p[same]) same++;
    }
    size_t prefixSize = std::min(key.size(), std::max(same, prev) + 1);
    size_t suffixSize = key.size() - prefixSize;
    ++ks.keyCount;
    ks.minKeyLen = std::min(key.size(), ks.minKeyLen);
    ks.maxKeyLen = std::max(key.size(), ks.maxKeyLen);
    ks.sumKeyLen += key.size();
    ks.sumValueLen += 8;
    ks.sumPrefixLen += prefixSize;
    ks.minPrefixLen = std::min(ks.minPrefixLen, prefixSize);
    ks.maxPrefixLen = std::max(ks.maxPrefixLen, prefixSize);
    ks.minSuffixLen = std::min(ks.minSuffixLen, suffixSize);
    ks.maxSuffixLen = std::max(ks.maxSuffixLen, suffixSize);
    if (ks.diff.size() < same) ks.diff.resize(same);
    for (size_t i = 0; i < same; ++i) { ++ks.diff[i].cur; ++ks.diff[i].cnt; }
    for (size_t i = same; i < ks.diff.size(); ++i) {
      ks.diff[i].max = std::max(ks.diff[i].cur, ks.diff[i].max);
      ks.diff[i].cur = 0;
    }
    prev = same;
  }
  return ks;
}

void write_file(const std::string& path, fstring data) {
  FILE* f = fopen(path.c_str(), "wb");
  if (!f) { perror(path.c_str()); exit(1); }
  fwrite(data.data(), 1, data.size(), f);
  fclose(f);
}

void index_seed(const std::string& path, std::vector<std::string> keys) {
  std::sort(keys.begin(), keys.end());
  keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
  TerarkIndexOptions opt;
  TerarkIndex::KeyStat ks = key_stat(keys);
  VecKeyReader reader(keys);
  std::unique_ptr<TerarkIndex> idx(TerarkIndex::Factory::Build(&reader, opt, ks, nullptr));
  std::string img;
  idx->SaveMmap([&](const void* d, size_t n) { img.append((const char*)d, n); });
  write_file(path, img);
  printf("%s: %s, %zu keys, %zu bytes\n", path.c_str(), idx->Name().c_str(), keys.size(), img.size());
}

std::string be64(uint64_t v) {
  std::string s(8, '\0');
  for (int i = 7; i >= 0; i--) { s[i] = char(v & 0xff); v >>= 8; }
  return s;
}

void huffman_seeds(const std::string& dir, fstring rec) {
  TerarkContext ctx;
  {
    freq_hist h;
    h.add_record(rec);
    h.finish();
    h.normalise(Huffman::NORMALISE);
    Huffman::encoder e(h.histogram());
    auto enc = e.encode(rec, &ctx);
    std::string s(1, '\0');
    s += char(e.table().size() & 0xff);
    s += char(e.table().size() >> 8);
    s.append((const char*)e.table().data(), e.table().size());
    s.append(enc.data.data(), enc.data.size());
    write_file(dir + "/o0", s);
  }
  freq_hist_o1 h;
  h.add_record(rec);
  h.finish();
  h.normalise(Huffman::NORMALISE);
  std::unique_ptr<Huffman::encoder_o1> e(new Huffman::encoder_o1(h.histogram()));
  const char* names[4] = {"o1_x1", "o1_x2", "o1_x4", "o1_x8"};
  for (unsigned w = 0; w < 4; w++) {
    EntropyBytes enc;
    switch (w) {
      case 0: enc = e->encode_x1(rec, &ctx); break;
      case 1: enc = e->encode_x2(rec, &ctx); break;
      case 2: enc = e->encode_x4(rec, &ctx); break;
      default: enc = e->encode_x8(rec, &ctx); break;
    }
    std::string s(1, char(1 | (w << 3)));
    s += char(e->table().size() & 0xff);
    s += char(e->table().size() >> 8);
    s.append((const char*)e->table().data(), e->table().size());
    s.append(enc.data.data(), enc.data.size());
    write_file(dir + "/" + names[w], s);
  }
}
}  // namespace

int main(int argc, char** argv) {
  if (argc != 4) return 2;
  std::string out = argv[1];
  std::vector<std::string> recs = {"alpha", "bravo charlie", "delta echo foxtrot",
                                   "golf hotel india juliet", "kilo", "lima mike november oscar"};
  size_t total = 0;
  for (auto& r : recs) total += r.size();
  {
    PlainBlobStore::MyBuilder b(total, recs.size(), out + "/plain");
    for (auto& r : recs) b.addRecord(r);
    b.finish();
  }
  {
    ZipOffsetBlobStore::MyBuilder b(out + "/zip_offset");
    for (auto& r : recs) b.addRecord(r);
    b.finish();
  }
  {
    freq_hist_o1 freq;
    for (auto& r : recs) freq.add_record(r);
    freq.finish();
    EntropyZipBlobStore::MyBuilder b(freq, 128, out + "/entropy_zip", 0, 3, 0, /*entropyTableCompress=*/true);
    for (auto& r : recs) b.addRecord(r);
    b.finish();
  }
  {
    MixedLenBlobStore::MyBuilder b(4, total, recs.size(), out + "/mixed_len");
    for (auto& r : recs) b.addRecord(r);
    b.finish();
  }

  const std::string idx = argv[2];
  {
    std::vector<std::string> keys = {"apple", "apricot", "banana", "blueberry", "cherry", "date",
                                     "elderberry", "fig", "grape", "grapefruit", "kiwi", "lemon"};
    index_seed(idx + "/nlt_words", keys);
  }
  {
    std::vector<std::string> keys;
    for (uint64_t i = 0; i < 64; i++) keys.push_back(be64(1000 + i));
    index_seed(idx + "/uint_dense", keys);
  }
  {
    std::vector<std::string> keys;
    for (uint64_t i = 0; i < 64; i++) keys.push_back(be64(1000 + i * i * 7));
    index_seed(idx + "/uint_sparse", keys);
  }
  {
    std::vector<std::string> keys;
    for (uint64_t i = 0; i < 48; i++) keys.push_back("user:" + be64(500 + i * 3) + "/field" + std::to_string(i % 5));
    index_seed(idx + "/prefix_uint_suffix", keys);
  }
  {
    std::vector<std::string> keys;
    for (uint64_t i = 0; i < 40; i++) keys.push_back("k" + std::to_string(i * 37) + "-fixedlen-suffix-padding");
    index_seed(idx + "/nlt_long", keys);
  }
  huffman_seeds(argv[3], fstring("the quick brown fox jumps over the lazy dog; the lazy dog sleeps"));
  return 0;
}
