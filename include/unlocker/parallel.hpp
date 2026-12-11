/*
  unlocker -- Zero-Dependency C++20 Coroutine + Worker Pool Parallel Executor
  Uses C++20 stackless coroutines (<coroutine>, co_await) scheduled onto a bounded worker thread pool
  when compiled with C++20, and transparently falls back to the same worker pool in C++17 mode.
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <queue>
#include <thread>
#include <utility>
#include <vector>

#if defined(__cpp_impl_coroutine) && __cpp_impl_coroutine >= 201902L
#  include <coroutine>
#  define UNLOCKER_HAS_COROUTINES 1
#else
#  define UNLOCKER_HAS_COROUTINES 0
#endif

namespace unlocker {
namespace parallel {

inline uint32_t ResolveWorkerCount(bool parallelEnabled, uint32_t requestedJobs, size_t itemCount) {
    if (!parallelEnabled || itemCount <= 1) return 1;
#if defined(__linux__)
    // Linux procfs is fast in-memory; scanning <256 PIDs inline (~3-8 ms) beats waking a thread pool
    if (requestedJobs == 0 && itemCount < 256) return 1;
#elif defined(__APPLE__)
    // macOS PROC_PIDREGIONPATHINFO scales well across Apple Silicon cores above 32 PIDs
    if (requestedJobs == 0 && itemCount < 32) return 1;
#endif
    uint32_t jobs = requestedJobs;
    if (jobs == 0) {
        unsigned int hw = std::thread::hardware_concurrency();
        jobs = (hw == 0) ? 4u : static_cast<uint32_t>(hw);
        // Cap at 8 workers to minimize thread-spawn overhead and kernel handle/VAD lock contention
        if (jobs > 8u) jobs = 8u;
    }
    if (jobs > itemCount) jobs = static_cast<uint32_t>(itemCount);
    return (jobs == 0) ? 1u : jobs;
}

// Lightweight multi-threaded worker pool for scheduling coroutines & parallel scan slices
class WorkerPool {
public:
    explicit WorkerPool(uint32_t threadCount) : stop_(false) {
        if (threadCount == 0) threadCount = 1;
        workers_.reserve(threadCount);
        for (uint32_t i = 0; i < threadCount; ++i) {
            workers_.emplace_back([this]() { WorkerLoop(); });
        }
    }

    ~WorkerPool() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& t : workers_) {
            if (t.joinable()) t.join();
        }
    }

    WorkerPool(const WorkerPool&) = delete;
    WorkerPool& operator=(const WorkerPool&) = delete;

    void Post(std::function<void()> fn) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            tasks_.push(std::move(fn));
        }
        cv_.notify_one();
    }

#if UNLOCKER_HAS_COROUTINES
    // Awaitable that suspends a C++20 coroutine and resumes it on a worker pool thread
    struct ScheduleAwaiter {
        WorkerPool& pool;
        bool await_ready() const noexcept { return false; }
        void await_suspend(std::coroutine_handle<> h) const {
            pool.Post([h]() mutable { h.resume(); });
        }
        void await_resume() const noexcept {}
    };

    ScheduleAwaiter Schedule() noexcept { return ScheduleAwaiter{ *this }; }
#endif

private:
    void WorkerLoop() {
        while (true) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [this]() { return stop_ || !tasks_.empty(); });
                if (stop_ && tasks_.empty()) return;
                task = std::move(tasks_.front());
                tasks_.pop();
            }
            if (task) task();
        }
    }

    std::mutex                        mu_;
    std::condition_variable           cv_;
    std::queue<std::function<void()>> tasks_;
    std::vector<std::thread>          workers_;
    bool                              stop_;
};

#if !defined(_WIN32)
inline WorkerPool& GetGlobalWorkerPool() {
    static WorkerPool* pool = new WorkerPool(ResolveWorkerCount(true, 0, 1024));
    return *pool;
}
#endif

#if UNLOCKER_HAS_COROUTINES

// Fire-and-join C++20 coroutine task backed by a shared latch counter
struct DetachedCoro {
    struct promise_type {
        DetachedCoro get_return_object() noexcept { return {}; }
        std::suspend_never initial_suspend() noexcept { return {}; }
        std::suspend_never final_suspend() noexcept { return {}; }
        void return_void() noexcept {}
        void unhandled_exception() noexcept {}
    };
};

// Launches one C++20 coroutine per worker lane; each coroutine co_awaits WorkerPool::Schedule()
// and dynamically pulls 4-item chunks via an atomic index (4x less cache-line bouncing, zero static imbalance!)
template <typename Item, typename Result, typename WorkerInitFn, typename ItemFn>
std::vector<Result> RunCoroParallel(
    const std::vector<Item>& items,
    bool parallelEnabled,
    uint32_t requestedJobs,
    WorkerInitFn&& makeWorkerState,
    ItemFn&& processItem)
{
    std::vector<Result> results(items.size());
    if (items.empty()) return results;

    uint32_t numWorkers = ResolveWorkerCount(parallelEnabled, requestedJobs, items.size());
    if (numWorkers <= 1) {
        auto state = makeWorkerState();
        for (size_t i = 0; i < items.size(); ++i) {
            results[i] = processItem(state, items[i]);
        }
        return results;
    }

    constexpr size_t kChunk = 4;
    std::atomic<size_t> nextIndex{ 0 };
    auto runLaneWork = [&]() {
        auto state = makeWorkerState();
        while (true) {
            size_t start = nextIndex.fetch_add(kChunk, std::memory_order_relaxed);
            if (start >= items.size()) break;
            size_t end = (std::min)(start + kChunk, items.size());
            for (size_t idx = start; idx < end; ++idx) {
                results[idx] = processItem(state, items[idx]);
            }
        }
    };

#if !defined(_WIN32)
    WorkerPool* poolPtr = nullptr;
    std::unique_ptr<WorkerPool> customPool;
    if (requestedJobs == 0) {
        poolPtr = &GetGlobalWorkerPool();
    } else {
        customPool = std::make_unique<WorkerPool>(numWorkers - 1);
        poolPtr = customPool.get();
    }
#else
    WorkerPool localPool(numWorkers - 1);
    WorkerPool* poolPtr = &localPool;
#endif

    uint32_t bgWorkers = numWorkers - 1;
    std::atomic<uint32_t> remaining{ bgWorkers };
    std::mutex doneMu;
    std::condition_variable doneCv;

    auto spawnLane = [&]() -> DetachedCoro {
        co_await poolPtr->Schedule();
        runLaneWork();
        if (remaining.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            std::lock_guard<std::mutex> lk(doneMu);
            doneCv.notify_one();
        }
    };

    for (uint32_t w = 0; w < bgWorkers; ++w) {
        spawnLane();
    }

    // Run one lane directly on the calling thread while background lanes execute
    runLaneWork();

    std::unique_lock<std::mutex> lk(doneMu);
    doneCv.wait(lk, [&]() { return remaining.load(std::memory_order_acquire) == 0; });
    return results;
}

#else

template <typename Item, typename Result, typename WorkerInitFn, typename ItemFn>
std::vector<Result> RunCoroParallel(
    const std::vector<Item>& items,
    bool parallelEnabled,
    uint32_t requestedJobs,
    WorkerInitFn&& makeWorkerState,
    ItemFn&& processItem)
{
    std::vector<Result> results(items.size());
    if (items.empty()) return results;

    uint32_t numWorkers = ResolveWorkerCount(parallelEnabled, requestedJobs, items.size());
    if (numWorkers <= 1) {
        auto state = makeWorkerState();
        for (size_t i = 0; i < items.size(); ++i) {
            results[i] = processItem(state, items[i]);
        }
        return results;
    }

    constexpr size_t kChunk = 4;
    std::atomic<size_t> nextIndex{ 0 };
    auto runLaneWork = [&]() {
        auto state = makeWorkerState();
        while (true) {
            size_t start = nextIndex.fetch_add(kChunk, std::memory_order_relaxed);
            if (start >= items.size()) break;
            size_t end = (std::min)(start + kChunk, items.size());
            for (size_t idx = start; idx < end; ++idx) {
                results[idx] = processItem(state, items[idx]);
            }
        }
    };

#if !defined(_WIN32)
    WorkerPool* poolPtr = nullptr;
    std::unique_ptr<WorkerPool> customPool;
    if (requestedJobs == 0) {
        poolPtr = &GetGlobalWorkerPool();
    } else {
        customPool = std::make_unique<WorkerPool>(numWorkers - 1);
        poolPtr = customPool.get();
    }
#else
    WorkerPool localPool(numWorkers - 1);
    WorkerPool* poolPtr = &localPool;
#endif

    uint32_t bgWorkers = numWorkers - 1;
    std::atomic<uint32_t> remaining{ bgWorkers };
    std::mutex doneMu;
    std::condition_variable doneCv;

    for (uint32_t w = 0; w < bgWorkers; ++w) {
        poolPtr->Post([&]() {
            runLaneWork();
            if (remaining.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                std::lock_guard<std::mutex> lk(doneMu);
                doneCv.notify_one();
            }
        });
    }

    runLaneWork();

    std::unique_lock<std::mutex> lk(doneMu);
    doneCv.wait(lk, [&]() { return remaining.load(std::memory_order_acquire) == 0; });
    return results;
}

#endif // UNLOCKER_HAS_COROUTINES

} // namespace parallel
} // namespace unlocker
