/* Floating point mixed with integer control flow (MBA leaves FP alone; the
 * flattener must still carry doubles and auto-vectorized values across the
 * dispatcher). Default /fp:precise, so results are bit-reproducible. */
#include <math.h>
#include <stdio.h>

static double newton_sqrt(double x) {
  if (x <= 0) return 0;
  double g = x > 1 ? x / 2 : 1;
  for (int i = 0; i < 60; i++) {
    double n = 0.5 * (g + x / g);
    if (n == g) break;
    g = n;
  }
  return g;
}

static double simpson(double (*f)(double), double a, double b, int n) {
  double h = (b - a) / n, s = f(a) + f(b);
  for (int i = 1; i < n; i++) s += f(a + i * h) * (i & 1 ? 4 : 2);
  return s * h / 3;
}

static double poly(double x) { return ((x - 3) * x + 2) * x - 1; }

static float saxpy_sum(int n) {
  static float x[1024], y[1024];
  for (int i = 0; i < n; i++) { x[i] = (float)i * 0.5f; y[i] = (float)(n - i); }
  for (int i = 0; i < n; i++) y[i] = 2.5f * x[i] + y[i];
  float s = 0;
  for (int i = 0; i < n; i++) s += y[i];
  return s;
}

int main(void) {
  double acc = 0;
  for (int i = 1; i <= 50; i++) {
    double r = newton_sqrt(i * 1.5);
    acc += r - sqrt(i * 1.5);
    if (i % 10 == 0) printf("sqrt(%g)=%.12f\n", i * 1.5, r);
  }
  printf("err=%.3e\n", acc);
  printf("simpson=%.10f\n", simpson(poly, -1.0, 2.0, 1000));
  printf("saxpy=%.3f\n", saxpy_sum(1000));
  long long trunc_sum = 0;
  for (int i = -20; i <= 20; i++) trunc_sum += (long long)(i * 2.75) + (long long)floor(i * 0.3);
  printf("trunc=%lld\n", trunc_sum);
  return (int)(trunc_sum & 0x3f);
}
