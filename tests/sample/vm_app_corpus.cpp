// C++ half of the application-shaped virtualization corpus
// (tests/sample/vm_app_corpus.c, tests/test_native_virtualization_app_corpus.py).
//
// /EHsc. The app_* functions have C++ linkage so the compiler keeps their
// unwind actions; the extern "C" drive_* wrappers are native drivers called
// from main() and are not candidates.
//
// Written for this repository; no third-party code.
#include <stdint.h>
#include <stdexcept>

extern "C" void corpus_note(int value);

// C++ linkage: under /EHsc an extern "C" function is assumed not to throw.
__declspec(noinline) void corpus_maybe_throw(int value)
{
    if (value % 7 == 6) {
        throw std::runtime_error("corpus");
    }
    corpus_note(value);
}

struct Tally {
    int id;
    explicit Tally(int value) : id(value) { corpus_note(100 + value); }
    ~Tally() { corpus_note(200 + id); }
};

// Destructor-only frame (__CxxFrameHandler4 without a try-block map): the
// handler never resumes inside the function.
__declspec(dllexport, noinline) int app_cpp_scoped(int value)
{
    Tally first(value & 7);
    corpus_maybe_throw(value);
    Tally second((value >> 3) & 7);
    corpus_maybe_throw(value + 1);
    return value * 3 + 1;
}

// A catch resumes inside the function: stays native.
__declspec(dllexport, noinline) int app_cpp_catching(int value)
{
    try {
        corpus_maybe_throw(value);
        return value + 1;
    } catch (const std::exception &) {
        corpus_note(77);
        return -value;
    }
}

struct Shape {
    virtual ~Shape() {}
    virtual int64_t area() const = 0;
    virtual int64_t perimeter() const = 0;
};

struct Rect final : Shape {
    int64_t width;
    int64_t height;
    Rect(int64_t w, int64_t h) : width(w), height(h) {}
    int64_t area() const override { return width * height; }
    int64_t perimeter() const override { return 2 * (width + height); }
};

struct Triangle final : Shape {
    int64_t base;
    int64_t height;
    int64_t side;
    Triangle(int64_t b, int64_t h, int64_t s) : base(b), height(h), side(s) {}
    int64_t area() const override { return base * height / 2; }
    int64_t perimeter() const override { return base + 2 * side; }
};

// Virtual dispatch through the vtable.
__declspec(dllexport, noinline) int64_t app_cpp_shape_total(const Shape *const *shapes, int count)
{
    int64_t total = 0;
    for (int index = 0; index < count; ++index) {
        total = total * 3 + shapes[index]->area() - shapes[index]->perimeter();
    }
    return total;
}

extern "C" int drive_cpp_scoped(int value)
{
    try {
        return app_cpp_scoped(value);
    } catch (const std::exception &) {
        corpus_note(500 + value);
        return -1000 - value;
    }
}

extern "C" int drive_cpp_catching(int value)
{
    return app_cpp_catching(value);
}

extern "C" int64_t drive_cpp_shapes(int seed)
{
    Rect r1(seed % 17 + 1, seed % 5 + 2);
    Rect r2(seed % 3 + 4, 9);
    Triangle t1(seed % 11 + 2, seed % 7 + 3, seed % 13 + 5);
    Triangle t2(6, seed % 19 + 1, 8);
    const Shape *shapes[4] = {&r1, &t1, &r2, &t2};
    return app_cpp_shape_total(shapes, (seed % 4) + 1);
}
