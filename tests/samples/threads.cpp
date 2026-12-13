#include <thread>
#include <vector>
#include <chrono>
struct Job { int *data; };
static void worker(Job *job) { std::this_thread::sleep_for(std::chrono::milliseconds(200)); *job->data = 42; }
static void idle() { std::this_thread::sleep_for(std::chrono::seconds(5)); }
int main() {
    Job bad{nullptr};
    std::vector<std::thread> pool;
    pool.emplace_back(idle);
    pool.emplace_back(idle);
    pool.emplace_back(worker, &bad);
    for (auto &t : pool) t.join();
}
