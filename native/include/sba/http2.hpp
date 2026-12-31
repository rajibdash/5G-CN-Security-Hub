// Author: Rajib Dash
// Description: HTTP/2 with mutual TLS 1.3 in one event loop, for servers and clients.
#pragma once

#include <nghttp2/nghttp2.h>
#include <openssl/ssl.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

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

// What this program shows to others. It is read at the start, and again when a file changes.
struct Holder {
  Certificate certificate;
  std::vector<Certificate> chain;  // Of authorities between it and the common one
  PrivateKey key;
};

// Read the certificate and its key, or throw if they do not belong together.
Holder load_holder(const TlsFiles& files);

using TlsContext = std::unique_ptr<SSL_CTX, Deleter<SSL_CTX_free>>;

// TLS 1.3 with certificates on both sides, and HTTP/2 only.
TlsContext make_tls(const Holder& holder, X509* authority, const std::string& revoked,
                    bool server);

class Connection;

// Counts the connections of all threads, so that the limits hold for the whole program.
class Census {
 public:
  explicit Census(Limits limits) : limits_(limits) {}

  bool enter();  // Return false if there is no room
  void leave();
  bool enter(const std::string& id);  // The same for one function
  void leave(const std::string& id);

 private:
  const Limits limits_;
  std::mutex mutex_;
  std::size_t open_ = 0;
  std::map<std::string, std::size_t> of_one_;
};

// Where a server sends its answer. It stays valid when the connection has ended.
struct Reply {
  uint64_t connection;
  int32_t stream;
};

using Handler = std::function<void(const Identity& caller, Request request, Reply reply)>;
// Nothing means that no answer came. The request may have been acted on.
using Receiver = std::function<void(std::optional<Response>)>;

// Runs a part of the connections in one thread, so nothing in here needs a lock. A program
// has one or several. One of them accepts connections, and hands each to the least busy one.
// Only ``post`` may be called from another thread.
class Loop {
 public:
  Loop(TlsFiles files, Limits limits, ProofVerifier& proofs, Census& census);
  ~Loop();
  Loop(const Loop&) = delete;
  Loop& operator=(const Loop&) = delete;

  // Accept connections, and return the port. ``others`` take a part of them. They must have
  // their handlers, and outlive the time in which this one runs.
  int listen(const std::string& host, int port, std::vector<Loop*> others);

  // Set what answers the requests. Do this before the first connection.
  void handle_with(Handler handler) { handler_ = std::move(handler); }

  // Run a function in the thread of this loop, after those that were given earlier.
  void post(std::function<void()> action);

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
  void adopt(int socket);
  void run_posted();
  void reload_files();
  void make_contexts();

  TlsFiles files_;
  Limits limits_;
  ProofVerifier& proofs_;
  Census& census_;
  const Certificate authority_;
  Holder holder_;
  const Identity self_;
  TlsContext server_tls_, client_tls_;
  Handler handler_;
  int listener_ = -1;
  uint64_t next_id_ = 1;
  std::map<uint64_t, std::unique_ptr<Connection>> connections_;
  std::string revoked_state_, holder_state_;
  Clock::time_point next_reload_;
  std::multimap<Clock::time_point, std::function<void()>> timers_;
  std::vector<Loop*> others_;
  std::atomic<std::size_t> load_ = 0;  // Connections that this loop serves, or will serve
  int wake_[2] = {-1, -1};             // A pipe that ends ``poll``
  std::mutex mutex_;                   // For ``posted_``
  std::vector<std::function<void()>> posted_;
};

}  // namespace sba
