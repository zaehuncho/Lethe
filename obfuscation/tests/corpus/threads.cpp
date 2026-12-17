// Multi-threaded: std::thread workers hashing independently, relaxed atomics,
// a mutex-protected accumulator, and a condition-variable producer/consumer
// queue. Every reported value is order-independent (commutative sums, per-
// thread results joined in order), so stdout is deterministic.
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

static std::atomic<uint64_t> g_atomic{0};
static std::mutex g_mu;
static uint64_t g_locked = 0;

static uint64_t work(unsigned id, unsigned n) {
  uint64_t h = 1469598103934665603ull ^ id;
  for (unsigned i = 0; i < n; ++i) {
    h ^= (uint64_t)i * 2654435761u + id;
    h *= 1099511628211ull;
    if ((i & 1023) == 0) {
      std::lock_guard<std::mutex> lk(g_mu);
      g_locked += h & 0xff;
    }
    g_atomic.fetch_add(i & 7, std::memory_order_relaxed);
  }
  return h;
}

struct Queue {
  std::mutex mu;
  std::condition_variable cv;
  std::deque<uint32_t> q;
  bool done = false;
};

int main() {
  const unsigned T = 8, N = 200000;
  std::vector<uint64_t> res(T);
  std::vector<std::thread> th;
  for (unsigned t = 0; t < T; ++t)
    th.emplace_back([&res, t] { res[t] = work(t, N + t * 1000); });
  for (auto &x : th)
    x.join();
  uint64_t x = 0;
  for (unsigned t = 0; t < T; ++t) {
    std::printf("t%u %016llx\n", t, (unsigned long long)res[t]);
    x ^= res[t];
  }

  Queue qu;
  std::atomic<uint64_t> consumed{0}, items{0};
  std::vector<std::thread> consumers;
  for (int c = 0; c < 3; ++c) {
    consumers.emplace_back([&] {
      for (;;) {
        std::unique_lock<std::mutex> lk(qu.mu);
        qu.cv.wait(lk, [&] { return qu.done || !qu.q.empty(); });
        if (qu.q.empty())
          return; // done and drained
        uint32_t v = qu.q.front();
        qu.q.pop_front();
        lk.unlock();
        consumed.fetch_add((uint64_t)v * v, std::memory_order_relaxed);
        items.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }
  for (uint32_t v = 1; v <= 5000; ++v) {
    {
      std::lock_guard<std::mutex> lk(qu.mu);
      qu.q.push_back(v);
    }
    qu.cv.notify_one();
  }
  {
    std::lock_guard<std::mutex> lk(qu.mu);
    qu.done = true;
  }
  qu.cv.notify_all();
  for (auto &c : consumers)
    c.join();

  std::printf("atomic=%llu locked=%llu xor=%016llx\n",
              (unsigned long long)g_atomic.load(), (unsigned long long)g_locked,
              (unsigned long long)x);
  std::printf("consumed=%llu items=%llu\n", (unsigned long long)consumed.load(),
              (unsigned long long)items.load());
  return (int)(x & 0x3f);
}
