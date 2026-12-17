// C++ exceptions + RAII. Under clang-cl /EHsc these lower to invoke +
// catchswitch/catchpad/cleanuppad funclets (MSVC personality); elsewhere to
// invoke + landingpad. Flattening must skip every function that carries EH
// pads; MBA / opaque predicates / bogus control flow still run around them.
#include <cstdio>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

static unsigned g_trace = 0;

struct Guard {
  int id;
  explicit Guard(int i) : id(i) { g_trace = g_trace * 31u + (unsigned)id; }
  ~Guard() {
    g_trace = g_trace * 17u + (unsigned)id;
    std::printf("~Guard(%d)\n", id);
  }
};

struct ParseError : std::runtime_error {
  int pos;
  ParseError(const std::string &m, int p) : std::runtime_error(m), pos(p) {}
};

static int parse_digit(char c, int pos) {
  if (c < '0' || c > '9')
    throw ParseError(std::string("bad char '") + c + "'", pos);
  return c - '0';
}

static long parse_number(const char *s) {
  Guard g(1);
  long v = 0;
  for (int i = 0; s[i]; ++i) {
    v = v * 10 + parse_digit(s[i], i);
    if (v > 1000000)
      throw std::overflow_error("too big");
  }
  return v;
}

static int nested(int depth) {
  Guard g(10 + depth);
  try {
    if (depth == 0)
      throw 42;
    return nested(depth - 1) + 1;
  } catch (int e) {
    if (depth < 2)
      throw; // rethrow until depth 2 catches it for good
    return e + depth;
  }
}

struct Resource {
  std::string name;
  Resource(std::string n, bool fail) : name(std::move(n)) {
    if (fail)
      throw std::invalid_argument("ctor failed: " + name);
  }
  ~Resource() { g_trace ^= (unsigned)name.size() * 7u; }
};

static int ctor_failure(int n) {
  std::vector<std::unique_ptr<Resource>> v;
  int made = 0;
  try {
    for (int i = 0; i < n; ++i) {
      v.push_back(std::make_unique<Resource>("r" + std::to_string(i), i == 3));
      ++made;
    }
  } catch (const std::invalid_argument &e) {
    std::printf("caught: %s after %d\n", e.what(), made);
  }
  return made * 100 + (int)v.size();
}

static int catch_all(int x) {
  try {
    switch (x % 5) {
    case 0:
      throw std::string("str");
    case 1:
      throw 3.5;
    case 2:
      throw std::logic_error("logic");
    case 3: {
      std::vector<int> small(2);
      return small.at((size_t)x); // throws std::out_of_range for x >= 2
    }
    default:
      return x;
    }
  } catch (const std::out_of_range &) {
    std::printf("out_of_range %d\n", x);
    return -3;
  } catch (const std::exception &e) {
    std::printf("std::exception %s\n", e.what());
    return -1;
  } catch (const std::string &s) {
    std::printf("string %s\n", s.c_str());
    return -4;
  } catch (...) {
    std::printf("unknown %d\n", x);
    return -2;
  }
}

static int noexcept_cleanup(int n) noexcept {
  // Destructors run on the normal path only; a throw here would terminate.
  int total = 0;
  for (int i = 0; i < n; ++i) {
    Guard g(100 + i);
    total += i * i;
  }
  return total;
}

int main() {
  const char *inputs[] = {"123", "98x7", "5000000", "0", "4567"};
  long sum = 0;
  for (const char *in : inputs) {
    try {
      long v = parse_number(in);
      std::printf("ok %s = %ld\n", in, v);
      sum += v;
    } catch (const ParseError &e) {
      std::printf("parse error at %d: %s\n", e.pos, e.what());
      sum -= e.pos;
    } catch (const std::exception &e) {
      std::printf("error: %s\n", e.what());
      sum -= 1;
    }
  }
  std::printf("nested=%d\n", nested(4));
  std::printf("ctor=%d\n", ctor_failure(6));
  int c = 0;
  for (int i = 0; i < 10; ++i)
    c += catch_all(i);
  std::printf("noexcept=%d\n", noexcept_cleanup(3));
  std::printf("catch_all=%d sum=%ld trace=%u\n", c, sum, g_trace);
  return (int)(sum & 0x3f);
}
