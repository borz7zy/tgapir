// tgapir: header-only C++17 wrapper over tgapir.h.
//
//   struct App : tgapir::Handler {
//       void on_result(tgapir::Request req, tgapir::FrameView body) override { ... }
//   };
//   auto app = std::make_shared<App>();
//   tgapir::Client client(params, app);   // the client keeps `app` alive until stopped
//   client.invoke(2, TGAPIR_KIND_MAIN, bytes);
//
// Handler methods run on reactor threads (see tgapir.h).
#ifndef TGAPIR_HPP
#define TGAPIR_HPP

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "tgapir.h"

namespace tgapir {

using Request = tgapir_request;

/// Borrowed TL bytes, valid during the callback. retain() keeps them without a copy.
class Frame;
class FrameView {
public:
    explicit FrameView(const tgapir_frame *f) noexcept : f_(f) {}
    const uint8_t *data() const noexcept { return tgapir_frame_data(f_, nullptr); }
    size_t size() const noexcept { return tgapir_frame_len(f_); }
    const uint8_t *begin() const noexcept { return data(); }
    const uint8_t *end() const noexcept { return data() + size(); }
    inline Frame retain() const;
    const tgapir_frame *get() const noexcept { return f_; }

private:
    const tgapir_frame *f_;
};

/// Owned TL bytes (move-only).
class Frame {
public:
    Frame() noexcept = default;
    explicit Frame(tgapir_frame *f) noexcept : f_(f) {}
    Frame(Frame &&o) noexcept : f_(std::exchange(o.f_, nullptr)) {}
    Frame &operator=(Frame &&o) noexcept {
        if (this != &o) {
            tgapir_frame_free(f_);
            f_ = std::exchange(o.f_, nullptr);
        }
        return *this;
    }
    Frame(const Frame &) = delete;
    Frame &operator=(const Frame &) = delete;
    ~Frame() { tgapir_frame_free(f_); }

    explicit operator bool() const noexcept { return f_ != nullptr; }
    const uint8_t *data() const noexcept { return tgapir_frame_data(f_, nullptr); }
    size_t size() const noexcept { return tgapir_frame_len(f_); }
    const uint8_t *begin() const noexcept { return data(); }
    const uint8_t *end() const noexcept { return data() + size(); }
    FrameView view() const noexcept { return FrameView(f_); }

private:
    tgapir_frame *f_ = nullptr;
};

inline Frame FrameView::retain() const { return Frame(tgapir_frame_retain(f_)); }

/// Event receiver. Override what you need; the defaults ignore the event.
struct Handler {
    virtual ~Handler() = default;
    virtual void on_result(Request, FrameView) {}
    virtual void on_error(Request, int32_t /*code*/, std::string_view /*message*/) {}
    virtual void on_failed(Request, int32_t /*reason*/) {}
    virtual void on_update(int32_t /*dc*/, FrameView) {}
    virtual void on_auth_key(int32_t /*dc*/, const std::array<uint8_t, 256> &) {}
    virtual void on_state(int32_t /*dc*/, int32_t /*kind*/, int32_t /*state*/) {}
    virtual void on_new_session(int32_t /*dc*/) {}
    virtual void on_time_offset(int32_t /*dc*/, int32_t /*offset*/) {}
};

struct AuthKey {
    int32_t dc;
    std::array<uint8_t, 256> key;
};

struct Params {
    int32_t api_id = 0;
    std::string device_model = "unknown", system_version = "unknown", app_version = "1.0";
    std::string system_lang_code = "en", lang_pack, lang_code = "en";
    bool test_servers = false;
    int32_t workers = 0;
    std::vector<AuthKey> auth_keys;
};

struct DcOption {
    int32_t id;
    std::string ip;
    uint16_t port;
    uint32_t flags = 0;
};

namespace detail {
// Exceptions must not cross into Rust: a throwing handler is swallowed.
template <class F> void safe(F &&f) noexcept {
    try {
        f();
    } catch (...) {
    }
}
using Holder = std::shared_ptr<Handler>;
inline Handler &h(void *ud) { return **static_cast<Holder *>(ud); }

inline void on_result(void *ud, tgapir_request r, const tgapir_frame *f) {
    safe([&] { h(ud).on_result(r, FrameView(f)); });
}
inline void on_error(void *ud, tgapir_request r, int32_t c, const char *m, size_t n) {
    safe([&] { h(ud).on_error(r, c, std::string_view(m, n)); });
}
inline void on_failed(void *ud, tgapir_request r, int32_t why) { safe([&] { h(ud).on_failed(r, why); }); }
inline void on_update(void *ud, int32_t dc, const tgapir_frame *f) {
    safe([&] { h(ud).on_update(dc, FrameView(f)); });
}
inline void on_auth_key(void *ud, int32_t dc, const uint8_t *k) {
    safe([&] { h(ud).on_auth_key(dc, *reinterpret_cast<const std::array<uint8_t, 256> *>(k)); });
}
inline void on_state(void *ud, int32_t dc, int32_t kind, int32_t st) {
    safe([&] { h(ud).on_state(dc, kind, st); });
}
inline void on_new_session(void *ud, int32_t dc) { safe([&] { h(ud).on_new_session(dc); }); }
inline void on_time_offset(void *ud, int32_t dc, int32_t off) { safe([&] { h(ud).on_time_offset(dc, off); }); }
inline void on_release(void *ud) { delete static_cast<Holder *>(ud); }
} // namespace detail

/// Owning client (move-only). The destructor stops it.
class Client {
public:
    Client(const Params &p, std::shared_ptr<Handler> handler) {
        static_assert(sizeof(std::array<uint8_t, 256>) == 256);
        std::vector<tgapir_auth_key> keys(p.auth_keys.size());
        for (size_t i = 0; i < keys.size(); i++) {
            keys[i].dc = p.auth_keys[i].dc;
            std::copy(p.auth_keys[i].key.begin(), p.auth_keys[i].key.end(), keys[i].key);
        }
        tgapir_params cp{};
        cp.api_id = p.api_id;
        cp.device_model = p.device_model.c_str();
        cp.system_version = p.system_version.c_str();
        cp.app_version = p.app_version.c_str();
        cp.system_lang_code = p.system_lang_code.c_str();
        cp.lang_pack = p.lang_pack.c_str();
        cp.lang_code = p.lang_code.c_str();
        cp.test_servers = p.test_servers;
        cp.workers = p.workers;
        cp.auth_keys = keys.data();
        cp.auth_keys_len = keys.size();

        tgapir_callbacks cb{};
        cb.user_data = new detail::Holder(std::move(handler)); // freed by on_release
        cb.on_result = detail::on_result;
        cb.on_error = detail::on_error;
        cb.on_failed = detail::on_failed;
        cb.on_update = detail::on_update;
        cb.on_auth_key = detail::on_auth_key;
        cb.on_state = detail::on_state;
        cb.on_new_session = detail::on_new_session;
        cb.on_time_offset = detail::on_time_offset;
        cb.on_release = detail::on_release;
        h_ = tgapir_create(&cp, &cb);
        if (h_ == 0) throw std::runtime_error("tgapir: failed to start");
    }
    Client(Client &&o) noexcept : h_(std::exchange(o.h_, 0)) {}
    Client &operator=(Client &&o) noexcept {
        if (this != &o) {
            stop();
            h_ = std::exchange(o.h_, 0);
        }
        return *this;
    }
    Client(const Client &) = delete;
    Client &operator=(const Client &) = delete;
    ~Client() { stop(); }

    void stop() noexcept {
        if (h_) tgapir_destroy(std::exchange(h_, 0));
    }
    tgapir_client handle() const noexcept { return h_; }

    Request invoke(int32_t dc, int32_t kind, const uint8_t *data, size_t len) const {
        return tgapir_invoke(h_, dc, kind, data, len);
    }
    template <class C> Request invoke(int32_t dc, int32_t kind, const C &bytes) const {
        return invoke(dc, kind, reinterpret_cast<const uint8_t *>(std::data(bytes)), std::size(bytes));
    }
    Request invoke(int32_t dc, int32_t kind, FrameView f) const { return tgapir_invoke_frame(h_, dc, kind, f.get()); }
    void cancel(Request r) const { tgapir_cancel(h_, r); }

    void set_network(bool available) const { tgapir_set_network(h_, available); }
    void pause() const { tgapir_pause(h_); }
    void resume() const { tgapir_resume(h_); }
    void reset_auth_key(int32_t dc) const { tgapir_reset_auth_key(h_, dc); }

    bool set_mtproxy(const std::string &host, uint16_t port, const std::string &secret) const {
        return tgapir_set_mtproxy(h_, host.c_str(), port, secret.c_str());
    }
    bool set_socks5_proxy(const std::string &host, uint16_t port, const std::string &user = {},
                          const std::string &password = {}) const {
        return tgapir_set_socks5_proxy(h_, host.c_str(), port, user.c_str(), password.c_str());
    }
    void clear_proxy() const { tgapir_clear_proxy(h_); }

    size_t set_dc_options(const std::vector<DcOption> &opts) const {
        std::vector<tgapir_dc_option> c(opts.size());
        for (size_t i = 0; i < opts.size(); i++) c[i] = {opts[i].id, opts[i].ip.c_str(), opts[i].port, opts[i].flags};
        return tgapir_set_dc_options(h_, c.data(), c.size());
    }
    size_t set_cdn_keys(const std::vector<std::string> &pems) const {
        std::vector<const char *> c;
        c.reserve(pems.size());
        for (auto &p : pems) c.push_back(p.c_str());
        return tgapir_set_cdn_keys(h_, c.data(), c.size());
    }

private:
    tgapir_client h_ = 0;
};

inline int32_t layer() { return tgapir_layer(); }

/// UTF-8 JSON of a push payload, or an empty Frame.
inline Frame decrypt_push(const std::array<uint8_t, 256> &secret, const std::string &p) {
    return Frame(tgapir_decrypt_push(secret.data(), p.c_str()));
}

struct SrpAnswer {
    std::array<uint8_t, 256> a;
    std::array<uint8_t, 32> m1;
};

/// See tgapir_srp_answer. Blocks; returns false on unsafe server parameters.
inline bool srp_answer(std::string_view password, const std::vector<uint8_t> &salt1, const std::vector<uint8_t> &salt2,
                       int32_t g, const std::vector<uint8_t> &p, const std::vector<uint8_t> &srp_b, SrpAnswer &out) {
    return tgapir_srp_answer(reinterpret_cast<const uint8_t *>(password.data()), password.size(), salt1.data(),
                             salt1.size(), salt2.data(), salt2.size(), g, p.data(), p.size(), srp_b.data(),
                             srp_b.size(), out.a.data(), out.m1.data());
}

} // namespace tgapir

#endif // TGAPIR_HPP
