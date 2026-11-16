// Virtual dispatch: single, multiple and virtual inheritance, pure virtuals,
// covariant-free overrides through base pointers, and a VARIADIC virtual
// overridden in a secondary base. Under the MSVC ABI the this-adjusting thunk
// for a variadic override is emitted with a `musttail` call -- a construct
// flattening and block splitting must leave alone.
#include <cstdarg>
#include <cstdio>
#include <memory>
#include <vector>

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

struct Shape {
  virtual ~Shape() = default;
  virtual long area() const = 0;
  virtual const char *name() const { return "shape"; }
  virtual long scaled(long k) const { return area() * k; }
};
struct Rect : Shape {
  long w, h;
  Rect(long w_, long h_) : w(w_), h(h_) {}
  long area() const override { return w * h; }
  const char *name() const override { return "rect"; }
};
struct Square : Rect {
  explicit Square(long s) : Rect(s, s) {}
  const char *name() const override { return "square"; }
  long scaled(long k) const override { return Rect::scaled(k) + 1; }
};
struct Tri : Shape {
  long b, h;
  Tri(long b_, long h_) : b(b_), h(h_) {}
  long area() const override { return b * h / 2; }
  const char *name() const override { return "tri"; }
};

struct Named {
  virtual ~Named() = default;
  virtual int tag() const { return 1; }
};
struct Counted {
  virtual ~Counted() = default;
  virtual int count() const { return 0; }
  virtual int sum(int n, ...) const;
};
int Counted::sum(int n, ...) const {
  va_list ap;
  va_start(ap, n);
  int s = 0;
  for (int i = 0; i < n; ++i)
    s += va_arg(ap, int);
  va_end(ap);
  return s + count();
}
struct Both : Named, Counted {
  int c;
  explicit Both(int c_) : c(c_) {}
  int tag() const override { return 2 + c; }
  int count() const override { return c * 10; }
  int sum(int n, ...) const override {
    va_list ap;
    va_start(ap, n);
    int s = 0;
    for (int i = 0; i < n; ++i)
      s += va_arg(ap, int) * 2;
    va_end(ap);
    return s + c;
  }
};

struct VBase {
  int v = 7;
  virtual ~VBase() = default;
  virtual int get() const { return v; }
};
struct VL : virtual VBase {
  int get() const override { return v + 1; }
};
struct VR : virtual VBase {
  int r = 3;
};
struct VD : VL, VR {
  int d = 5;
};

NOINLINE static int call_sum(const Counted *c, int salt) {
  return c->sum(4, salt, salt + 1, salt + 2, salt + 3);
}

// The same variadic virtual declared in BOTH bases and overridden once: the
// vtable slot for the second base needs a this-adjusting thunk, and a thunk
// for a variadic function is emitted as a `musttail` forward.
struct VA {
  virtual ~VA() = default;
  virtual int vf(int n, ...) const { return n; }
  int pa = 1;
};
struct VB2 {
  virtual ~VB2() = default;
  virtual int vf(int n, ...) const { return -n; }
  int pb = 2;
};
struct VC : VA, VB2 {
  int vf(int n, ...) const override {
    va_list ap;
    va_start(ap, n);
    int s = 0;
    for (int i = 0; i < n; ++i)
      s += va_arg(ap, int);
    va_end(ap);
    return s * 3 + pa + pb;
  }
};
NOINLINE static int via_second_base(const VB2 *b, int k) {
  return b->vf(3, k, k + 1, k + 2);
}

int main() {
  std::vector<std::unique_ptr<Shape>> shapes;
  for (long i = 1; i <= 12; ++i) {
    switch (i % 3) {
    case 0:
      shapes.push_back(std::make_unique<Rect>(i, i + 2));
      break;
    case 1:
      shapes.push_back(std::make_unique<Square>(i));
      break;
    default:
      shapes.push_back(std::make_unique<Tri>(i * 2, i + 1));
      break;
    }
  }
  long total = 0;
  for (const auto &s : shapes) {
    long a = s->area(), sc = s->scaled(3);
    std::printf("%s %ld %ld\n", s->name(), a, sc);
    total += a ^ sc;
  }

  Both b1(4), b2(9);
  Counted base;
  const Counted *cs[] = {&b1, &base, &b2};
  int vs = 0;
  for (int i = 0; i < 3; ++i)
    vs += call_sum(cs[i], i * 10);
  const Named *nm = &b2;
  std::printf("variadic=%d tag=%d count=%d\n", vs, nm->tag(), b1.count());
  VC vc;
  VB2 plain;
  std::printf("thunk=%d plain=%d\n", via_second_base(&vc, 10), via_second_base(&plain, 10));

  VD d;
  VBase *vb = &d;
  VR *vr = &d;
  std::printf("vbase=%d vr=%d vd=%d\n", vb->get(), vr->r + vr->get(), d.d);
  std::printf("total=%ld\n", total);
  return (int)(total % 97);
}
