// The C++ wrapper: help.getConfig on the test servers.
//   c++ -std=c++17 -I crates/tgapir-capi/include crates/tgapir-capi/examples/c/hello.cpp
//   -L target/debug -ltgapir_c -o hello
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <mutex>

#include "tgapir.hpp"

struct App : tgapir::Handler {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;

    void finish() {
        std::lock_guard<std::mutex> g(mu);
        done = true;
        cv.notify_one();
    }
    void on_result(tgapir::Request req, tgapir::FrameView body) override {
        std::printf("result of #%llu: %zu bytes\n", (unsigned long long)req, body.size());
        finish();
    }
    void on_error(tgapir::Request, int32_t code, std::string_view msg) override {
        std::printf("rpc_error %d %.*s\n", code, (int)msg.size(), msg.data());
        finish();
    }
    void on_failed(tgapir::Request, int32_t reason) override {
        std::printf("failed: %d\n", reason);
        finish();
    }
};

int main() {
    const char *id = std::getenv("TG_API_ID");
    if (!id) return 2;
    tgapir::Params p;
    p.api_id = std::atoi(id);
    p.device_model = "tgapir C++ example";
    p.test_servers = true;
    auto app = std::make_shared<App>();
    tgapir::Client client(p, app);
    const uint8_t get_config[] = {0x6b, 0x18, 0xf9, 0xc4};
    client.invoke(2, TGAPIR_KIND_MAIN, get_config);
    std::unique_lock<std::mutex> l(app->mu);
    app->cv.wait(l, [&] { return app->done; });
}
