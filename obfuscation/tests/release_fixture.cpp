// The compile-time obfuscation release fixture (tools/obfuscation_fixture.py).
// corpus/mini_app.cpp exits with the low bits of its script CRC; this wrapper
// exits 0 only when that result is the known one, because a clean-Windows
// launch check expects exit 0.
#define main lethe_mini_app_main
#include "corpus/mini_app.cpp"
#undef main

int main() {
  const int result = lethe_mini_app_main();
  std::printf("mini_app result=%d\n", result);
  return result == 63 ? 0 : 1;
}
