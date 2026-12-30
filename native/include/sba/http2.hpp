// Author: Rajib Dash
// Description: HTTP/2 with mutual TLS 1.3 in one event loop, for servers and clients.
#pragma once

#include <nghttp2/nghttp2.h>
#include <openssl/ssl.h>

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>

#include "sba/checks.hpp"
#include "sba/crypto.hpp"

namespace sba {

using Clock = std::chrono::steady_clock;

struct Request {
  std::string method;
  std::string path;
  Fields headers = {};  // Names in lower case
  std::string body = {};
};

// The files that TLS needs.
struct TlsFiles {
  std::string certificate;
  std::string key;
  std::string authority;
  std::string revoked;  // Empty is no list
};

struct Limits {
  std::size_t body = 65'536;
  std::size_t headers = 32'768;
  std::size_t connections = 64;
  std::size_t connections_for_one = 16;  // So that one function cannot take them all
  uint32_t streams = 32;
  int resets = 100;  // More cancelled requests than this end the connection
  std::size_t waiting = 256;  // Requests to one other function
  std::chrono::milliseconds idle{60'000};
  std::chrono::milliseconds handshake{5'000};
  std::chrono::milliseconds request{5'000};
};

using TlsContext = std::unique_ptr<SSL_CTX, Deleter<SSL_CTX_free>>;

// TLS 1.3 with certificates on both sides, and HTTP/2 only.
TlsContext make_tls(const TlsFiles& files, bool server);

class Connection;

// Where a server sends its answer. It stays valid when the connection has ended.
struct Reply {
  uint64_t connection;
  int32_t stream;
};

using Handler = std::function<void(const Identity& caller, Request request, Reply reply)>;
// Nothing means that no answer came. The request may have been acted on.
using Receiver = std::function<void(std::optional<Response>)>;

// Runs every connection of this program in one thread, so nothing needs a lock.
class Loop {
 public:
  Loop(TlsFiles files, Limits limits, ProofVerifier& proofs);
  ~Loop();
  Loop(const Loop&) = delete;
  Loop& operator=(const Loop&) = delete;

  // Accept connections, and return the port.
  int listen(const std::string& host, int port, Handler handler);

  // Send the answer to a request. If the caller has left, nothing happens.
  void respond(Reply reply, Response response);

  // Send a request over an open or new connection. It is never sent twice.
  void send(const std::string& host, int port, const std::string& server_id, Request request,
            Receiver receiver);

  // Call a function once, after some time.
  void after(std::chrono::milliseconds wait, std::function<void()> action) {
    timers_.emplace(Clock::now() + wait, std::move(action));
  }

  // Work until ``stop`` returns true. Every open request then gets no answer, while the
  // objects that wait for one still exist.
  void run(const std::function<bool()>& stop);

  const Limits& limits() const { return limits_; }

 private:
  friend class Connection;

  void accept_all();
  void reload_revocations();
  std::size_t open_connections(const Identity& peer) const;

  TlsFiles files_;
  Limits limits_;
  ProofVerifier& proofs_;
  TlsContext server_tls_, client_tls_;
  Handler handler_;
  int listener_ = -1;
  uint64_t next_id_ = 1;
  std::map<uint64_t, std::unique_ptr<Connection>> connections_;
  std::string revoked_state_;
  Clock::time_point next_reload_;
  std::multimap<Clock::time_point, std::function<void()>> timers_;
};

}  // namespace sba
