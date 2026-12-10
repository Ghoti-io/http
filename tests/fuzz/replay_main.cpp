/**
 * @file
 *
 * Feed each named file once through a fuzz harness's entry point, in an
 * ordinary build with no libFuzzer, so that `make test` replays the committed
 * corpora. A harness reports a broken invariant by aborting, so a nonzero exit
 * or a signal is the failure; this prints the file it was on first, since the
 * abort leaves no other way to tell which input it was.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size);

int main(int argc, char * argv[]) {
  if (argc < 2) {
    std::fprintf(stderr, "usage: replay FILE...\n");
    return 2;
  }
  for (int i = 1; i < argc; i++) {
    std::ifstream in(argv[i], std::ios::binary);
    if (!in) {
      std::fprintf(stderr, "replay: cannot open %s\n", argv[i]);
      return 2;
    }
    std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::fprintf(stderr, "replay: %s\n", argv[i]);
    LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(bytes.data()), bytes.size());
  }
  std::printf("replay: %d inputs, no invariant broken\n", argc - 1);
  return 0;
}
