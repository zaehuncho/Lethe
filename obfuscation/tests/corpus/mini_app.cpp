// A mid-sized, real-world-shaped program: a tiny scripting language (lexer,
// recursive-descent parser, virtual AST, tree-walking interpreter with
// scopes, recursion limits and exceptions for parse/runtime errors), an LZ77
// compressor with a round-trip check, table-driven CRC32, and an STL-heavy
// word-frequency pass (unordered_map + sort with lambdas). Heavy on invoke /
// EH cleanups, virtual calls, std::string/std::map/std::vector templates.
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lang {

enum class Tok {
  Num, Ident, Let, Fn, If, Then, Else, While, Do, End, Print,
  Op, LParen, RParen, Comma, Semi, Assign, Eof
};

struct Token {
  Tok kind = Tok::Eof;
  std::string text;
  int64_t value = 0;
  int line = 1;
};

struct ParseError : std::runtime_error {
  int line;
  ParseError(const std::string &m, int l) : std::runtime_error(m), line(l) {}
};
struct RuntimeError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

static int64_t wrap(uint64_t v) { return (int64_t)v; }

class Lexer {
public:
  explicit Lexer(const std::string &s) : src(s) {}
  std::vector<Token> run() {
    std::vector<Token> out;
    for (;;) {
      skip();
      Token t;
      t.line = line;
      if (pos >= src.size()) {
        t.kind = Tok::Eof;
        out.push_back(t);
        return out;
      }
      unsigned char c = (unsigned char)src[pos];
      if (std::isdigit(c)) {
        uint64_t v = 0;
        while (pos < src.size() && std::isdigit((unsigned char)src[pos]))
          v = v * 10 + (uint64_t)(src[pos++] - '0');
        t.kind = Tok::Num;
        t.value = wrap(v);
      } else if (std::isalpha(c) || c == '_') {
        size_t st = pos;
        while (pos < src.size() &&
               (std::isalnum((unsigned char)src[pos]) || src[pos] == '_'))
          pos++;
        t.text = src.substr(st, pos - st);
        t.kind = keyword(t.text);
      } else {
        pos++;
        switch (c) {
        case '(': t.kind = Tok::LParen; break;
        case ')': t.kind = Tok::RParen; break;
        case ',': t.kind = Tok::Comma; break;
        case ';': t.kind = Tok::Semi; break;
        case '=':
          if (eat('=')) { t.kind = Tok::Op; t.text = "=="; }
          else t.kind = Tok::Assign;
          break;
        case '!':
          t.kind = Tok::Op;
          t.text = eat('=') ? "!=" : "!";
          break;
        case '<': case '>':
          t.kind = Tok::Op;
          t.text = std::string(1, (char)c);
          if (eat('=')) t.text += '=';
          break;
        case '&':
          if (!eat('&')) throw ParseError("expected &&", line);
          t.kind = Tok::Op; t.text = "&&";
          break;
        case '|':
          if (!eat('|')) throw ParseError("expected ||", line);
          t.kind = Tok::Op; t.text = "||";
          break;
        case '+': case '-': case '*': case '/': case '%':
          t.kind = Tok::Op;
          t.text = std::string(1, (char)c);
          break;
        default:
          throw ParseError(std::string("unexpected character '") + (char)c + "'", line);
        }
      }
      out.push_back(std::move(t));
    }
  }

private:
  bool eat(char c) {
    if (pos < src.size() && src[pos] == c) { pos++; return true; }
    return false;
  }
  void skip() {
    while (pos < src.size()) {
      char c = src[pos];
      if (c == '\n') { line++; pos++; }
      else if (c == ' ' || c == '\t' || c == '\r') pos++;
      else if (c == '#') { while (pos < src.size() && src[pos] != '\n') pos++; }
      else break;
    }
  }
  static Tok keyword(const std::string &s) {
    static const std::map<std::string, Tok> kw = {
        {"let", Tok::Let}, {"fn", Tok::Fn}, {"if", Tok::If},
        {"then", Tok::Then}, {"else", Tok::Else}, {"while", Tok::While},
        {"do", Tok::Do}, {"end", Tok::End}, {"print", Tok::Print}};
    auto it = kw.find(s);
    return it == kw.end() ? Tok::Ident : it->second;
  }
  const std::string &src;
  size_t pos = 0;
  int line = 1;
};

struct Interp;

struct Expr {
  virtual ~Expr() = default;
  virtual int64_t eval(Interp &in) const = 0;
};
using ExprP = std::unique_ptr<Expr>;

struct Stmt {
  virtual ~Stmt() = default;
  virtual void exec(Interp &in) const = 0;
};
using StmtP = std::unique_ptr<Stmt>;

struct FnDef {
  std::vector<std::string> params;
  std::shared_ptr<Expr> body;
};

struct Interp {
  std::vector<std::map<std::string, int64_t>> frames{1};
  std::map<std::string, FnDef> fns;
  std::string out;
  int depth = 0;
  uint64_t steps = 0;

  int64_t lookup(const std::string &n) {
    ++steps;
    auto &top = frames.back();
    auto it = top.find(n);
    if (it != top.end()) return it->second;
    auto g = frames.front().find(n);
    if (g != frames.front().end()) return g->second;
    throw RuntimeError("unknown variable '" + n + "'");
  }
  void assign(const std::string &n, int64_t v, bool define) {
    auto &top = frames.back();
    if (define || top.count(n)) { top[n] = v; return; }
    auto g = frames.front().find(n);
    if (g == frames.front().end()) throw RuntimeError("assignment to undefined '" + n + "'");
    g->second = v;
  }
  int64_t call(const std::string &name, const std::vector<int64_t> &args) {
    auto it = fns.find(name);
    if (it == fns.end()) throw RuntimeError("unknown function '" + name + "'");
    const FnDef &f = it->second;
    if (f.params.size() != args.size()) throw RuntimeError("arity mismatch calling '" + name + "'");
    if (depth >= 400) throw RuntimeError("stack overflow in '" + name + "'");
    std::map<std::string, int64_t> frame;
    for (size_t i = 0; i < args.size(); ++i) frame[f.params[i]] = args[i];
    frames.push_back(std::move(frame));
    ++depth;
    struct Pop {
      Interp &in;
      ~Pop() { in.frames.pop_back(); --in.depth; }
    } pop{*this};
    std::shared_ptr<Expr> body = f.body; // keep alive across redefinition
    return body->eval(*this);
  }
};

struct Num : Expr {
  int64_t v;
  explicit Num(int64_t x) : v(x) {}
  int64_t eval(Interp &) const override { return v; }
};
struct Var : Expr {
  std::string name;
  explicit Var(std::string n) : name(std::move(n)) {}
  int64_t eval(Interp &in) const override { return in.lookup(name); }
};
struct Unary : Expr {
  char op;
  ExprP e;
  Unary(char o, ExprP x) : op(o), e(std::move(x)) {}
  int64_t eval(Interp &in) const override {
    int64_t v = e->eval(in);
    return op == '-' ? wrap(0 - (uint64_t)v) : (int64_t)(v == 0);
  }
};
struct Binary : Expr {
  std::string op;
  ExprP l, r;
  Binary(std::string o, ExprP a, ExprP b) : op(std::move(o)), l(std::move(a)), r(std::move(b)) {}
  int64_t eval(Interp &in) const override {
    if (op == "&&") return l->eval(in) != 0 && r->eval(in) != 0;
    if (op == "||") return l->eval(in) != 0 || r->eval(in) != 0;
    int64_t a = l->eval(in), b = r->eval(in);
    switch (op[0]) {
    case '+': return wrap((uint64_t)a + (uint64_t)b);
    case '-': return wrap((uint64_t)a - (uint64_t)b);
    case '*': return wrap((uint64_t)a * (uint64_t)b);
    case '/':
    case '%':
      if (b == 0) throw RuntimeError("division by zero");
      if (b == -1) return op[0] == '/' ? wrap(0 - (uint64_t)a) : 0;
      return op[0] == '/' ? a / b : a % b;
    case '<': return op.size() == 1 ? a < b : a <= b;
    case '>': return op.size() == 1 ? a > b : a >= b;
    case '=': return a == b;
    case '!': return a != b;
    default: throw RuntimeError("bad operator " + op);
    }
  }
};
struct Call : Expr {
  std::string fn;
  std::vector<ExprP> args;
  int64_t eval(Interp &in) const override {
    std::vector<int64_t> v;
    v.reserve(args.size());
    for (const auto &a : args) v.push_back(a->eval(in));
    return in.call(fn, v);
  }
};
struct IfExpr : Expr {
  ExprP c, t, e;
  int64_t eval(Interp &in) const override { return c->eval(in) ? t->eval(in) : e->eval(in); }
};

struct LetStmt : Stmt {
  std::string name;
  ExprP e;
  bool define;
  void exec(Interp &in) const override { in.assign(name, e->eval(in), define); }
};
struct PrintStmt : Stmt {
  ExprP e;
  void exec(Interp &in) const override {
    in.out += std::to_string(e->eval(in));
    in.out += '\n';
  }
};
struct ExprStmt : Stmt {
  ExprP e;
  void exec(Interp &in) const override { (void)e->eval(in); }
};
struct WhileStmt : Stmt {
  ExprP cond;
  std::vector<StmtP> body;
  void exec(Interp &in) const override {
    uint64_t guard = 0;
    while (cond->eval(in)) {
      if (++guard > 1000000) throw RuntimeError("loop limit");
      for (const auto &s : body) s->exec(in);
    }
  }
};
struct FnStmt : Stmt {
  std::string name;
  FnDef def;
  void exec(Interp &in) const override { in.fns[name] = def; }
};

class Parser {
public:
  explicit Parser(std::vector<Token> t) : toks(std::move(t)) {}
  std::vector<StmtP> program() {
    std::vector<StmtP> out;
    while (cur().kind != Tok::Eof) out.push_back(stmt());
    return out;
  }

private:
  const Token &cur() const { return toks[p]; }
  const Token &next() { return toks[p++]; }
  bool isOp(const char *s) const { return cur().kind == Tok::Op && cur().text == s; }
  void expect(Tok k, const char *what) {
    if (cur().kind != k) throw ParseError(std::string("expected ") + what, cur().line);
    ++p;
  }
  StmtP stmt() {
    if (cur().kind == Tok::Let) {
      ++p;
      auto s = std::make_unique<LetStmt>();
      if (cur().kind != Tok::Ident) throw ParseError("expected name after let", cur().line);
      s->name = next().text;
      expect(Tok::Assign, "'='");
      s->e = expr();
      s->define = true;
      expect(Tok::Semi, "';'");
      return s;
    }
    if (cur().kind == Tok::Ident && toks[p + 1].kind == Tok::Assign) {
      auto s = std::make_unique<LetStmt>();
      s->name = next().text;
      ++p;
      s->e = expr();
      s->define = false;
      expect(Tok::Semi, "';'");
      return s;
    }
    if (cur().kind == Tok::Fn) {
      ++p;
      auto s = std::make_unique<FnStmt>();
      if (cur().kind != Tok::Ident) throw ParseError("expected function name", cur().line);
      s->name = next().text;
      expect(Tok::LParen, "'('");
      while (cur().kind == Tok::Ident) {
        s->def.params.push_back(next().text);
        if (cur().kind != Tok::Comma) break;
        ++p;
      }
      expect(Tok::RParen, "')'");
      expect(Tok::Assign, "'='");
      s->def.body = std::shared_ptr<Expr>(expr().release());
      expect(Tok::Semi, "';'");
      return s;
    }
    if (cur().kind == Tok::Print) {
      ++p;
      auto s = std::make_unique<PrintStmt>();
      s->e = expr();
      expect(Tok::Semi, "';'");
      return s;
    }
    if (cur().kind == Tok::While) {
      ++p;
      auto s = std::make_unique<WhileStmt>();
      s->cond = expr();
      expect(Tok::Do, "'do'");
      while (cur().kind != Tok::End) {
        if (cur().kind == Tok::Eof) throw ParseError("unterminated while", cur().line);
        s->body.push_back(stmt());
      }
      ++p;
      return s;
    }
    auto s = std::make_unique<ExprStmt>();
    s->e = expr();
    expect(Tok::Semi, "';'");
    return s;
  }
  ExprP expr() {
    if (cur().kind == Tok::If) {
      ++p;
      auto e = std::make_unique<IfExpr>();
      e->c = expr();
      expect(Tok::Then, "'then'");
      e->t = expr();
      expect(Tok::Else, "'else'");
      e->e = expr();
      return e;
    }
    return orExpr();
  }
  ExprP orExpr() {
    ExprP l = andExpr();
    while (isOp("||")) { ++p; l = std::make_unique<Binary>("||", std::move(l), andExpr()); }
    return l;
  }
  ExprP andExpr() {
    ExprP l = cmp();
    while (isOp("&&")) { ++p; l = std::make_unique<Binary>("&&", std::move(l), cmp()); }
    return l;
  }
  ExprP cmp() {
    ExprP l = add();
    static const char *ops[] = {"<", ">", "<=", ">=", "==", "!="};
    for (const char *o : ops)
      if (isOp(o)) { ++p; return std::make_unique<Binary>(o, std::move(l), add()); }
    return l;
  }
  ExprP add() {
    ExprP l = mul();
    while (isOp("+") || isOp("-")) {
      std::string o = next().text;
      l = std::make_unique<Binary>(o, std::move(l), mul());
    }
    return l;
  }
  ExprP mul() {
    ExprP l = unary();
    while (isOp("*") || isOp("/") || isOp("%")) {
      std::string o = next().text;
      l = std::make_unique<Binary>(o, std::move(l), unary());
    }
    return l;
  }
  ExprP unary() {
    if (isOp("-") || isOp("!")) {
      char o = next().text[0];
      return std::make_unique<Unary>(o, unary());
    }
    return primary();
  }
  ExprP primary() {
    const Token &t = cur();
    if (t.kind == Tok::Num) { ++p; return std::make_unique<Num>(t.value); }
    if (t.kind == Tok::Ident) {
      std::string name = next().text;
      if (cur().kind != Tok::LParen) return std::make_unique<Var>(name);
      ++p;
      auto c = std::make_unique<Call>();
      c->fn = name;
      if (cur().kind != Tok::RParen) {
        for (;;) {
          c->args.push_back(expr());
          if (cur().kind != Tok::Comma) break;
          ++p;
        }
      }
      expect(Tok::RParen, "')'");
      return c;
    }
    if (t.kind == Tok::LParen) {
      ++p;
      ExprP e = expr();
      expect(Tok::RParen, "')'");
      return e;
    }
    throw ParseError("unexpected token", t.line);
  }
  std::vector<Token> toks;
  size_t p = 0;
};

static std::string run_script(const std::string &src, uint64_t *steps) {
  Interp in;
  try {
    Parser ps(Lexer(src).run());
    std::vector<StmtP> prog = ps.program();
    for (const auto &s : prog) s->exec(in);
  } catch (const ParseError &e) {
    in.out += "parse error line " + std::to_string(e.line) + ": " + e.what() + "\n";
  } catch (const RuntimeError &e) {
    in.out += std::string("runtime error: ") + e.what() + "\n";
  }
  *steps += in.steps;
  return in.out;
}

} // namespace lang

namespace util {

static uint32_t crc_table[256];
static void crc_init() {
  for (uint32_t i = 0; i < 256; ++i) {
    uint32_t c = i;
    for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
    crc_table[i] = c;
  }
}
static uint32_t crc32(const uint8_t *p, size_t n) {
  uint32_t c = 0xFFFFFFFFu;
  for (size_t i = 0; i < n; ++i) c = crc_table[(c ^ p[i]) & 0xFF] ^ (c >> 8);
  return c ^ 0xFFFFFFFFu;
}

// LZ77: groups of 8 items behind a flag byte; literal = 1 byte,
// match = 2 bytes (12-bit distance, 4-bit length-3).
static std::vector<uint8_t> lz_compress(const std::vector<uint8_t> &in) {
  std::vector<uint8_t> out;
  size_t i = 0;
  while (i < in.size()) {
    size_t flag_pos = out.size();
    out.push_back(0);
    for (int bit = 0; bit < 8 && i < in.size(); ++bit) {
      size_t best_len = 0, best_dist = 0;
      size_t start = i > 4095 ? i - 4095 : 0;
      for (size_t j = start; j < i; ++j) {
        size_t len = 0;
        while (len < 18 && i + len < in.size() && in[j + len] == in[i + len]) ++len;
        if (len > best_len) { best_len = len; best_dist = i - j; }
      }
      if (best_len >= 3) {
        out[flag_pos] |= (uint8_t)(1u << bit);
        out.push_back((uint8_t)(best_dist & 0xFF));
        out.push_back((uint8_t)(((best_dist >> 8) << 4) | (best_len - 3)));
        i += best_len;
      } else {
        out.push_back(in[i++]);
      }
    }
  }
  return out;
}
static std::vector<uint8_t> lz_decompress(const std::vector<uint8_t> &in) {
  std::vector<uint8_t> out;
  size_t i = 0;
  while (i < in.size()) {
    uint8_t flags = in[i++];
    for (int bit = 0; bit < 8 && i < in.size(); ++bit) {
      if (flags & (1u << bit)) {
        if (i + 1 >= in.size()) throw std::runtime_error("truncated match");
        size_t dist = in[i] | ((size_t)(in[i + 1] >> 4) << 8);
        size_t len = (size_t)(in[i + 1] & 15) + 3;
        i += 2;
        if (dist == 0 || dist > out.size()) throw std::runtime_error("bad distance");
        for (size_t k = 0; k < len; ++k) out.push_back(out[out.size() - dist]);
      } else {
        out.push_back(in[i++]);
      }
    }
  }
  return out;
}

static std::string gen_text(int words, uint32_t seed) {
  static const char *vocab[] = {"lethe", "packer", "stub", "section", "import", "the",
                                "a", "of", "and", "code", "flatten", "opaque",
                                "predicate", "seed", "build", "release", "binary", "loader"};
  std::string s;
  for (int i = 0; i < words; ++i) {
    seed = seed * 1103515245u + 12345u;
    s += vocab[(seed >> 16) % (sizeof vocab / sizeof vocab[0])];
    s += (i % 11 == 10) ? ".\n" : " ";
  }
  return s;
}

} // namespace util

int main() {
  using namespace lang;
  const char *scripts[] = {
      "# recursion + loops\n"
      "fn fact(n) = if n < 2 then 1 else n * fact(n - 1);\n"
      "fn fib(n) = if n < 2 then n else fib(n - 1) + fib(n - 2);\n"
      "fn gcd(a, b) = if b == 0 then a else gcd(b, a % b);\n"
      "let i = 0; let acc = 0;\n"
      "while i < 16 do acc = acc * 31 + fact(i) % 1000003 + fib(i); i = i + 1; end\n"
      "print acc; print gcd(1071, 462); print fact(25); print -7 / 2; print -7 % 3;\n",

      "# collatz with nested loops\n"
      "let n = 1; let total = 0; let longest = 0; let arg = 0;\n"
      "while n <= 60 do\n"
      "  let x = n; let steps = 0;\n"
      "  while x != 1 do\n"
      "    x = if x % 2 == 0 then x / 2 else 3 * x + 1;\n"
      "    steps = steps + 1;\n"
      "  end\n"
      "  total = total + steps;\n"
      "  if steps > longest then 0 else 0;\n"
      "  longest = if steps > longest then steps else longest;\n"
      "  arg = if steps == longest then n else arg;\n"
      "  n = n + 1;\n"
      "end\n"
      "print total; print longest; print arg;\n",

      "fn isprime(n) = n > 1 && primeloop(n, 2);\n"
      "fn primeloop(n, d) = if d * d > n then 1 else if n % d == 0 then 0 else primeloop(n, d + 1);\n"
      "let k = 0; let c = 0; let s = 0;\n"
      "while k < 300 do c = c + isprime(k); s = s + (if isprime(k) then k else 0); k = k + 1; end\n"
      "print c; print s; print !0 + !5 + (3 <= 3) + (4 >= 5) + (1 || 0) + (0 && 1);\n",

      "let a = 10;\nprint a / (a - 10);\nprint 1;\n",        // runtime error
      "let b = 5;\nprint b + c;\n",                          // unknown variable
      "let q = 3\nprint q;\n",                               // parse error (missing ;)
      "fn down(n) = down(n + 1);\nprint down(0);\n",          // recursion limit
      "let x = 9223372036854775807; print x + 1; print x * 3; print 0 - x - 1;\n"
      "print (0 - x - 1) / (0 - 1); print (0 - x - 1) % (0 - 1);\n", // wraparound
      "print 5 @ 3;\n",                                      // lexer error
  };
  std::string all;
  uint64_t steps = 0;
  for (const char *s : scripts) {
    std::string out = run_script(s, &steps);
    std::printf("%s---\n", out.c_str());
    all += out;
  }

  util::crc_init();
  std::string text = util::gen_text(1500, 7u);
  std::vector<uint8_t> raw(text.begin(), text.end());
  std::vector<uint8_t> packed = util::lz_compress(raw);
  std::vector<uint8_t> back = util::lz_decompress(packed);
  uint32_t crc_raw = util::crc32(raw.data(), raw.size());
  uint32_t crc_back = util::crc32(back.data(), back.size());
  std::printf("lz %zu -> %zu roundtrip=%s crc=%08x\n", raw.size(), packed.size(),
              (back == raw && crc_raw == crc_back) ? "ok" : "FAIL", crc_raw);
  try {
    std::vector<uint8_t> bad = packed;
    bad[1] = 0xFF; // first item is a literal; corrupt the flags of group 2 instead
    bad[0] = 0xFF;
    (void)util::lz_decompress(bad);
    std::printf("corrupt stream accepted\n");
  } catch (const std::exception &e) {
    std::printf("corrupt stream rejected: %s\n", e.what());
  }

  std::unordered_map<std::string, int> freq;
  std::string word;
  for (char ch : text) {
    if (std::isalpha((unsigned char)ch)) word += ch;
    else if (!word.empty()) { ++freq[word]; word.clear(); }
  }
  std::vector<std::pair<std::string, int>> ranked(freq.begin(), freq.end());
  std::sort(ranked.begin(), ranked.end(), [](const auto &x, const auto &y) {
    return x.second != y.second ? x.second > y.second : x.first < y.first;
  });
  for (size_t i = 0; i < 6 && i < ranked.size(); ++i)
    std::printf("%s=%d ", ranked[i].first.c_str(), ranked[i].second);
  std::printf("\n");

  uint32_t final_crc = util::crc32((const uint8_t *)all.data(), all.size());
  std::printf("steps=%llu script_crc=%08x\n", (unsigned long long)steps, final_crc);
  return (int)(final_crc & 0x7f);
}
