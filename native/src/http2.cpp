// Author: Rajib Dash
// Description: HTTP/2 with mutual TLS 1.3 in one event loop, for servers and clients.
#include "sba/http2.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <vector>

namespace sba {
namespace {

constexpr std::array<unsigned char, 3> kHttp2 = {2, 'h', '2'};
constexpr std::size_t kSendAhead = 65'536;     // Enough to fill the socket
constexpr std::size_t kStopReading = 262'144;  // A peer that does not read must wait
constexpr int kReadsInARow = 16;               // Then it is the turn of the others

int choose_http2(SSL*, const unsigned char** chosen, unsigned char* length,
                 const unsigned char* offered, unsigned offered_length, void*) {
  for (unsigned i = 0; i < offered_length; i += 1U + offered[i])
    if (offered[i] == 2 && i + 2 < offered_length && !std::memcmp(offered + i + 1, "h2", 2)) {
      *chosen = offered + i + 1;
      *length = 2;
      return SSL_TLSEXT_ERR_OK;
    }
  return SSL_TLSEXT_ERR_ALERT_FATAL;
}

void set_options(int socket) {
  const int on = 1;
  fcntl(socket, F_SETFL, fcntl(socket, F_GETFL) | O_NONBLOCK);
  fcntl(socket, F_SETFD, FD_CLOEXEC);
  setsockopt(socket, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
}

// An address of IPv4 or IPv6, in the form that the system wants.
struct Address {
  sockaddr_storage value{};
  socklen_t length = 0;
  const sockaddr* get() const { return reinterpret_cast<const sockaddr*>(&value); }
};

// A name is refused: whoever controls the name service could then choose the other side.
Address read_address(const std::string& host, int port) {
  Address address;
  const auto network_port = htons(static_cast<uint16_t>(port));
  sockaddr_in four{};
  sockaddr_in6 six{};
  if (port < 0 || port > 65'535) throw std::runtime_error("a port must be from 0 to 65535");
  if (inet_pton(AF_INET, host.c_str(), &four.sin_addr) == 1) {
    four.sin_family = AF_INET;
    four.sin_port = network_port;
    std::memcpy(&address.value, &four, address.length = sizeof four);
  } else if (host.find('%') == std::string::npos &&  // Some systems would drop what follows
             inet_pton(AF_INET6, host.c_str(), &six.sin6_addr) == 1) {
    six.sin6_family = AF_INET6;
    six.sin6_port = network_port;
    std::memcpy(&address.value, &six, address.length = sizeof six);
  } else {
    throw std::runtime_error("an address must be IPv4 or IPv6, not a name");
  }
  return address;
}

// Return when a certificate ends, at most a year from now.
Clock::time_point end_of(const X509* certificate) {
  constexpr int most = 365;
  int days = 0, seconds = 0;
  if (ASN1_TIME_diff(&days, &seconds, nullptr, X509_get0_notAfter(certificate)) != 1)
    return Clock::now();
  if (days >= most) return Clock::now() + std::chrono::hours(24 * most);
  return Clock::now() + std::chrono::hours(24 * days) + std::chrono::seconds(seconds);
}

nghttp2_nv field(const std::string& name, const std::string& value) {
  // A token must not end up in the table that compresses later headers
  const bool secret = name == "authorization" || name == "3gpp-sbi-client-credentials";
  return {const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(name.data())),
          const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(value.data())), name.size(),
          value.size(),
          static_cast<uint8_t>(secret ? NGHTTP2_NV_FLAG_NO_INDEX : NGHTTP2_NV_FLAG_NONE)};
}

// A number that changes whenever somebody replaces or rewrites the file.
std::string file_state(const std::string& path) {
  struct stat info {};
  if (path.empty() || stat(path.c_str(), &info) != 0) return "";
#ifdef __APPLE__
  const auto& time = info.st_mtimespec;
#else
  const auto& time = info.st_mtim;
#endif
  return std::to_string(info.st_ino) + " " + std::to_string(info.st_size) + " " +
         std::to_string(time.tv_sec) + "." + std::to_string(time.tv_nsec);
}

}  // namespace

Holder load_holder(const TlsFiles& files) {
  Holder holder;
  const std::unique_ptr<BIO, Deleter<BIO_free_all>> file(
      BIO_new_file(files.certificate.c_str(), "r"));
  while (file) {
    Certificate next(PEM_read_bio_X509(file.get(), nullptr, nullptr, nullptr));
    if (!next) break;
    if (holder.certificate) holder.chain.push_back(std::move(next));
    else holder.certificate = std::move(next);
  }
  ERR_clear_error();
  if (!holder.certificate) throw std::runtime_error("cannot load the certificate");
  holder.key = load_private_key(files.key);
  if (X509_check_private_key(holder.certificate.get(), holder.key.get()) != 1) {
    ERR_clear_error();
    throw std::runtime_error("the certificate belongs to another key");
  }
  return holder;
}

TlsContext make_tls(const Holder& holder, X509* authority, const std::string& revoked,
                    bool server) {
  TlsContext tls(SSL_CTX_new(server ? TLS_server_method() : TLS_client_method()));
  if (!tls || !SSL_CTX_set_min_proto_version(tls.get(), TLS1_3_VERSION) ||
      SSL_CTX_use_certificate(tls.get(), holder.certificate.get()) != 1 ||
      SSL_CTX_use_PrivateKey(tls.get(), holder.key.get()) != 1 ||
      X509_STORE_add_cert(SSL_CTX_get_cert_store(tls.get()), authority) != 1)
    throw std::runtime_error("cannot use the certificate, its key, or the authority");
  for (const auto& item : holder.chain)
    if (SSL_CTX_add1_chain_cert(tls.get(), item.get()) != 1)
      throw std::runtime_error("cannot use the chain of the certificate");
  SSL_CTX_set_verify(tls.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
  SSL_CTX_set_mode(tls.get(), SSL_MODE_ENABLE_PARTIAL_WRITE |
                                  SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                                  SSL_MODE_RELEASE_BUFFERS);
  // A resumed session would skip the check of the certificate
  SSL_CTX_set_session_cache_mode(tls.get(), SSL_SESS_CACHE_OFF);
  SSL_CTX_set_num_tickets(tls.get(), 0);
  if (server) SSL_CTX_set_alpn_select_cb(tls.get(), choose_http2, nullptr);
  else SSL_CTX_set_alpn_protos(tls.get(), kHttp2.data(), kHttp2.size());
  if (!revoked.empty()) {
    X509_STORE* store = SSL_CTX_get_cert_store(tls.get());
    X509_LOOKUP* lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
    // This reads lists only. A certificate in the file does not become an authority
    if (!lookup || X509_load_crl_file(lookup, revoked.c_str(), X509_FILETYPE_PEM) < 1 ||
        !X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK))
      throw std::runtime_error("cannot load the revocation list");
  }
  return tls;
}

bool Census::enter() {
  const std::lock_guard lock(mutex_);
  if (open_ >= limits_.connections) return false;
  ++open_;
  return true;
}

void Census::leave() {
  const std::lock_guard lock(mutex_);
  --open_;
}

bool Census::enter(const std::string& id) {
  const std::lock_guard lock(mutex_);
  std::size_t& count = of_one_[id];
  if (count >= limits_.connections_for_one) return false;
  ++count;
  return true;
}

void Census::leave(const std::string& id) {
  const std::lock_guard lock(mutex_);
  const auto found = of_one_.find(id);
  if (--found->second == 0) of_one_.erase(found);
}

// One TLS connection that carries HTTP/2, as a server or as a client.
class Connection {
 public:
  Connection(Loop& loop, uint64_t id, int socket, bool server, std::string expected = "")
      : loop_(loop), id_(id), socket_(socket), server_(server), expected_(std::move(expected)),
        deadline_(Clock::now() + loop.limits_.handshake),
        tls_(SSL_new(server ? loop.server_tls_.get() : loop.client_tls_.get())) {
    if (!tls_ || SSL_set_fd(tls_.get(), socket) != 1) throw std::bad_alloc();
    if (server) SSL_set_accept_state(tls_.get());
    else SSL_set_connect_state(tls_.get());
    blocked_on_write_ = !server;  // A client speaks first, once it is connected
  }

  ~Connection() {
    if (session_) SSL_shutdown(tls_.get());  // Only says goodbye, does not wait
    nghttp2_session_del(session_);
    close(socket_);
    ERR_clear_error();
    if (!server_) return;
    if (peer_) loop_.census_.leave(peer_->id);
    loop_.census_.leave();
    --loop_.load_;
  }

  Connection(const Connection&) = delete;
  Connection& operator=(const Connection&) = delete;

  int socket() const { return socket_; }
  bool closed() const { return closed_; }
  bool server() const { return server_; }
  bool busy() const { return more_; }
  std::string address;  // Of the server, for a client

  // Return whether a client can send one more request.
  bool usable() const {
    return !closed_ && !leaving_ &&
           (!session_ || nghttp2_session_check_request_allowed(session_));
  }
  std::size_t waiting() const { return queued_.size() + streams_.size(); }
  const std::string& expected() const { return expected_; }

  short wanted() const {
    short events = 0;
    if (output_.size() - sent_ < kStopReading) events |= POLLIN;
    if (blocked_on_write_ || output_.size() > sent_ ||
        (session_ && nghttp2_session_want_write(session_)))
      events |= POLLOUT;
    return events;
  }

  // Read what has arrived, and act on it.
  void on_ready(short events) {
    if (closed_) return;
    more_ = false;
    if (!session_ && !handshake()) return;
    if (output_.size() - sent_ >= kStopReading) {
      if (events & (POLLHUP | POLLERR)) finish();
      return;
    }
    std::array<unsigned char, 16'384> data;
    for (int i = 0; i < kReadsInARow && !closed_; ++i) {
      ERR_clear_error();
      const int count = SSL_read(tls_.get(), data.data(), static_cast<int>(data.size()));
      if (count <= 0) return after_error(count);
      if (server_) deadline_ = Clock::now() + loop_.limits_.idle;
      // Only the length of a frame decides here, before any of it is stored
      if (nghttp2_session_mem_recv(session_, data.data(), static_cast<std::size_t>(count)) < 0)
        return finish();
    }
    more_ = true;
  }

  // Send what is waiting, as far as the socket takes it.
  void flush() {
    while (session_ && !closed_) {
      while (output_.size() - sent_ < kSendAhead) {
        const uint8_t* data = nullptr;
        const auto count = nghttp2_session_mem_send(session_, &data);
        if (count < 0) return finish();
        if (count == 0) break;
        output_.append(reinterpret_cast<const char*>(data), static_cast<std::size_t>(count));
      }
      if (output_.size() == sent_) {
        output_.clear();
        sent_ = 0;
        // After a GOAWAY of ours, or one of the other side's without open requests
        if (!nghttp2_session_want_read(session_) && !nghttp2_session_want_write(session_))
          finish();
        return;
      }
      ERR_clear_error();
      const int count = SSL_write(tls_.get(), output_.data() + sent_,
                                  static_cast<int>(output_.size() - sent_));
      if (count <= 0) return after_error(count);
      blocked_on_write_ = false;
      sent_ += static_cast<std::size_t>(count);
    }
  }

  // End what takes too long, and return when to look again.
  Clock::time_point check_time(Clock::time_point now) {
    if (!closed_ && (((server_ || !session_) && now >= deadline_) || now >= trusted_until_))
      finish();
    if (closed_) return Clock::time_point::max();
    auto next = !server_ && session_ ? trusted_until_ : std::min(deadline_, trusted_until_);
    if (server_) return next;
    std::vector<Receiver> late;
    for (auto& waiting : queued_)
      if (waiting.receiver && now >= waiting.deadline)
        late.push_back(std::exchange(waiting.receiver, nullptr));
    std::erase_if(queued_, [](const Queued& waiting) { return !waiting.receiver; });
    for (auto& [stream, state] : streams_) {
      if (!state.receiver || now < state.deadline) continue;
      late.push_back(std::exchange(state.receiver, nullptr));
      nghttp2_submit_rst_stream(session_, NGHTTP2_FLAG_NONE, stream, NGHTTP2_CANCEL);
    }
    for (const auto& waiting : queued_) next = std::min(next, waiting.deadline);
    for (const auto& [stream, state] : streams_)
      if (state.receiver) next = std::min(next, state.deadline);
    for (auto& receiver : late) receiver(std::nullopt);
    return next;
  }

  void respond(int32_t stream, Response response) {
    const auto found = streams_.find(stream);
    if (closed_ || found == streams_.end()) return;
    Stream& state = found->second;
    state.output = std::move(response.body);
    std::vector<nghttp2_nv> fields;
    const std::string status_name = ":status", status = std::to_string(response.status);
    const std::string length_name = "content-length", length = std::to_string(state.output.size());
    fields.push_back(field(status_name, status));
    for (const auto& [name, value] : response.headers) fields.push_back(field(name, value));
    if (response.status != 204) fields.push_back(field(length_name, length));
    nghttp2_data_provider source{{0}, read_output};
    if (nghttp2_submit_response(session_, stream, fields.data(), fields.size(), &source) != 0)
      nghttp2_submit_rst_stream(session_, NGHTTP2_FLAG_NONE, stream, NGHTTP2_INTERNAL_ERROR);
  }

  void send(Request request, Receiver receiver) {
    queued_.push_back({std::move(request), std::move(receiver),
                       Clock::now() + loop_.limits_.request});
    if (session_) submit_queued();
  }

  // Give up. The requests that wait for an answer get none.
  void finish() {
    if (closed_) return;
    closed_ = true;
    std::vector<Receiver> left;
    for (auto& waiting : queued_) left.push_back(std::move(waiting.receiver));
    for (auto& [stream, state] : streams_)
      if (state.receiver) left.push_back(std::exchange(state.receiver, nullptr));
    queued_.clear();
    for (auto& receiver : left) receiver(std::nullopt);
  }

  void finish_if_revoked(const ProofVerifier& proofs) {
    const Certificate shown(session_ ? SSL_get1_peer_certificate(tls_.get()) : nullptr);
    if (shown && proofs.is_revoked(shown.get())) finish();
  }

 private:
  struct Stream {
    Fields headers = {};
    std::size_t header_size = 0;
    std::string body = {};
    std::string output = {};
    std::size_t output_sent = 0;
    bool answered = false;   // The handler has the request, or it was refused
    bool too_long = false;
    Receiver receiver = nullptr;
    Clock::time_point deadline = {};
  };
  struct Queued {
    Request request;
    Receiver receiver;
    Clock::time_point deadline;
  };

  void after_error(int result) {
    switch (SSL_get_error(tls_.get(), result)) {
      case SSL_ERROR_WANT_READ:
        blocked_on_write_ = false;
        return;
      case SSL_ERROR_WANT_WRITE:
        blocked_on_write_ = true;
        return;
      default:
        finish();
    }
  }

  // Return true when TLS is complete and the other side is a known kind of function.
  bool handshake() {
    ERR_clear_error();
    const int result = SSL_do_handshake(tls_.get());
    if (result != 1) {
      after_error(result);
      return false;
    }
    blocked_on_write_ = false;
    const unsigned char* protocol = nullptr;
    unsigned length = 0;
    SSL_get0_alpn_selected(tls_.get(), &protocol, &length);
    const Certificate shown(SSL_get1_peer_certificate(tls_.get()));
    if (length != 2 || std::memcmp(protocol, "h2", 2) || !shown ||
        SSL_get_verify_result(tls_.get()) != X509_V_OK) {
      finish();
      return false;
    }
    try {
      const Identity peer = read_identity(shown.get());
      if (server_ ? !loop_.census_.enter(peer.id) : peer.id != expected_) {
        finish();
        return false;
      }
      peer_ = peer;
      trusted_until_ = end_of(shown.get());
    } catch (const Refused&) {
      finish();
      return false;
    }
    start_session();
    deadline_ = Clock::now() + loop_.limits_.idle;
    submit_queued();
    return true;
  }

  void start_session() {
    nghttp2_session_callbacks* callbacks = nullptr;
    if (nghttp2_session_callbacks_new(&callbacks) != 0) throw std::bad_alloc();
    nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, on_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(callbacks, on_header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, on_data);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, on_frame);
    nghttp2_session_callbacks_set_on_frame_send_callback(callbacks, on_sent);
    nghttp2_session_callbacks_set_on_frame_not_send_callback(callbacks, on_not_sent);
    nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, on_close);
    const int error = server_ ? nghttp2_session_server_new(&session_, callbacks, this)
                              : nghttp2_session_client_new(&session_, callbacks, this);
    nghttp2_session_callbacks_del(callbacks);
    if (error) throw std::bad_alloc();
    const std::array<nghttp2_settings_entry, 3> settings = {{
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, loop_.limits_.streams},
        {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, static_cast<uint32_t>(loop_.limits_.headers)},
        {NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
    }};
    nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, settings.data(), settings.size());
  }

  void submit_queued() {
    while (!queued_.empty()) {
      Queued waiting = std::move(queued_.front());
      queued_.pop_front();
      const Request& request = waiting.request;
      const Fields fixed = {{":authority", address}, {":method", request.method},
                            {":path", request.path}, {":scheme", "https"}};
      std::vector<nghttp2_nv> fields;
      for (const auto& [name, value] : fixed) fields.push_back(field(name, value));
      for (const auto& [name, value] : request.headers) fields.push_back(field(name, value));
      nghttp2_data_provider source{{0}, read_output};
      const int32_t stream =
          nghttp2_submit_request(session_, nullptr, fields.data(), fields.size(),
                                 request.body.empty() ? nullptr : &source, nullptr);
      if (stream < 0) {
        waiting.receiver(std::nullopt);
        continue;
      }
      Stream& state = streams_[stream];
      state.output = std::move(waiting.request.body);
      state.receiver = std::move(waiting.receiver);
      state.deadline = waiting.deadline;
    }
  }

  // --- Called by nghttp2 -------------------------------------------------------------

  static Connection& self(void* user) { return *static_cast<Connection*>(user); }

  static int on_begin_headers(nghttp2_session*, const nghttp2_frame* frame, void* user) {
    Connection& connection = self(user);
    if (connection.server_ && frame->headers.cat == NGHTTP2_HCAT_REQUEST)
      connection.streams_.try_emplace(frame->hd.stream_id);
    return 0;
  }

  static int on_header(nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name,
                       std::size_t name_length, const uint8_t* value, std::size_t value_length,
                       uint8_t, void* user) {
    Connection& connection = self(user);
    const auto found = connection.streams_.find(frame->hd.stream_id);
    if (found == connection.streams_.end()) return 0;
    Stream& stream = found->second;
    stream.header_size += name_length + value_length + 32;  // As RFC 9113 counts them
    if (stream.header_size > connection.loop_.limits_.headers)
      return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;  // Cancels this request
    const std::string key(reinterpret_cast<const char*>(name), name_length);
    const std::string text(reinterpret_cast<const char*>(value), value_length);
    if (key == ":status") stream.headers.clear();  // It follows a preliminary answer
    // Repeated headers are joined, so that none is hidden
    const auto [place, fresh] = stream.headers.emplace(key, text);
    if (!fresh) place->second += ", " + text;
    return 0;
  }

  static int on_data(nghttp2_session* session, uint8_t, int32_t id, const uint8_t* data,
                     std::size_t length, void* user) {
    Connection& connection = self(user);
    const auto found = connection.streams_.find(id);
    if (found == connection.streams_.end() || found->second.too_long) return 0;
    Stream& stream = found->second;
    if (stream.body.size() + length <= connection.loop_.limits_.body) {
      stream.body.append(reinterpret_cast<const char*>(data), length);
      return 0;
    }
    stream.too_long = true;
    stream.body.clear();
    if (connection.server_) {
      stream.answered = true;
      connection.respond(id, {413});
    } else {
      nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, id, NGHTTP2_CANCEL);
    }
    return 0;
  }

  static int on_frame(nghttp2_session* session, const nghttp2_frame* frame, void* user) {
    Connection& connection = self(user);
    if (frame->hd.type == NGHTTP2_GOAWAY) connection.leaving_ = true;
    if (frame->hd.type == NGHTTP2_RST_STREAM && connection.server_ &&
        ++connection.resets_ > connection.loop_.limits_.resets)
      nghttp2_session_terminate_session(session, NGHTTP2_ENHANCE_YOUR_CALM);
    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        frame->hd.flags & NGHTTP2_FLAG_END_STREAM)
      connection.complete(frame->hd.stream_id);
    return 0;
  }

  // After an answer to a request that is too long, stop the rest of the request.
  static int on_sent(nghttp2_session* session, const nghttp2_frame* frame, void* user) {
    Connection& connection = self(user);
    if (!connection.server_ || !(frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) return 0;
    const auto found = connection.streams_.find(frame->hd.stream_id);
    if (found != connection.streams_.end() && found->second.too_long)
      nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id,
                                NGHTTP2_NO_ERROR);
    return 0;
  }

  // A request that ended before it was sent has no stream that could close.
  static int on_not_sent(nghttp2_session* session, const nghttp2_frame* frame, int,
                         void* user) {
    if (!self(user).server_ && frame->hd.type == NGHTTP2_HEADERS)
      return on_close(session, frame->hd.stream_id, 0, user);
    return 0;
  }

  static int on_close(nghttp2_session*, int32_t id, uint32_t, void* user) {
    Connection& connection = self(user);
    const auto found = connection.streams_.find(id);
    if (found == connection.streams_.end()) return 0;
    const Receiver receiver = std::move(found->second.receiver);
    connection.streams_.erase(found);
    if (receiver) receiver(std::nullopt);
    return 0;
  }

  static ssize_t read_output(nghttp2_session*, int32_t id, uint8_t* buffer, std::size_t length,
                             uint32_t* flags, nghttp2_data_source*, void* user) {
    Connection& connection = self(user);
    const auto found = connection.streams_.find(id);
    if (found == connection.streams_.end()) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    Stream& stream = found->second;
    const std::size_t count = std::min(length, stream.output.size() - stream.output_sent);
    std::copy_n(stream.output.data() + stream.output_sent, count, buffer);
    stream.output_sent += count;
    if (stream.output_sent == stream.output.size()) *flags |= NGHTTP2_DATA_FLAG_EOF;
    return static_cast<ssize_t>(count);
  }

  void complete(int32_t id) {
    const auto found = streams_.find(id);
    if (found == streams_.end() || found->second.answered || found->second.too_long) return;
    Stream& stream = found->second;
    stream.answered = true;
    const auto take = [&stream](const char* name) {
      const auto node = stream.headers.extract(name);
      return node ? node.mapped() : std::string();
    };
    if (server_) {
      Request request{take(":method"), take(":path")};
      take(":scheme");
      take(":authority");
      request.headers = std::move(stream.headers);
      request.body = std::move(stream.body);
      try {
        loop_.handler_(*peer_, std::move(request), {id_, id});
      } catch (const std::exception& error) {  // It must not pass through nghttp2
        std::fprintf(stderr, "a request failed: %s\n", error.what());
        respond(id, {500});
      }
      return;
    }
    const std::string status = take(":status");  // nghttp2 has checked its form
    const Receiver receiver = std::exchange(stream.receiver, nullptr);
    if (receiver)
      receiver(Response{std::stoi(status), std::move(stream.headers), std::move(stream.body)});
  }

  Loop& loop_;
  const uint64_t id_;
  const int socket_;
  const bool server_;
  const std::string expected_;
  Clock::time_point deadline_;
  // When the other side's certificate ends. An open connection must not outlive it
  Clock::time_point trusted_until_ = Clock::time_point::max();
  std::unique_ptr<SSL, Deleter<SSL_free>> tls_;
  nghttp2_session* session_ = nullptr;
  std::optional<Identity> peer_;
  std::map<int32_t, Stream> streams_;
  std::deque<Queued> queued_;
  std::string output_;
  std::size_t sent_ = 0;
  int resets_ = 0;
  bool blocked_on_write_ = false;
  bool more_ = false;     // Data may be left that ``poll`` does not see
  bool leaving_ = false;  // The other side takes no new requests
  bool closed_ = false;
};

Loop::Loop(TlsFiles files, Limits limits, ProofVerifier& proofs, Census& census)
    : files_(std::move(files)), limits_(limits), proofs_(proofs), census_(census),
      authority_(load_certificate(files_.authority)), holder_(load_holder(files_)),
      self_(read_identity(holder_.certificate.get())),
      server_tls_(make_tls(holder_, authority_.get(), files_.revoked, true)),
      client_tls_(make_tls(holder_, authority_.get(), files_.revoked, false)),
      revoked_state_(file_state(files_.revoked)),
      holder_state_(file_state(files_.certificate) + "/" + file_state(files_.key)),
      next_reload_(Clock::now()) {
  std::signal(SIGPIPE, SIG_IGN);
  if (pipe(wake_) != 0) throw std::runtime_error("cannot create a pipe");
  for (const int end : wake_) {
    fcntl(end, F_SETFL, fcntl(end, F_GETFL) | O_NONBLOCK);
    fcntl(end, F_SETFD, FD_CLOEXEC);
  }
}

Loop::~Loop() {
  for (auto& [id, connection] : connections_) connection->finish();
  connections_.clear();
  if (listener_ >= 0) close(listener_);
  for (const int end : wake_) close(end);
}

int Loop::listen(const std::string& host, int port, std::vector<Loop*> others) {
  others_ = std::move(others);
  Address address = read_address(host, port);
  const int on = 1, off = 0;
  const bool six = address.value.ss_family == AF_INET6;
  listener_ = socket(address.value.ss_family, SOCK_STREAM, 0);
  if (listener_ < 0 || setsockopt(listener_, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) != 0 ||
      // The address :: then stands for every address of both kinds
      (six && setsockopt(listener_, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off) != 0) ||
      bind(listener_, address.get(), address.length) != 0 || ::listen(listener_, 128) != 0 ||
      getsockname(listener_, reinterpret_cast<sockaddr*>(&address.value), &address.length) != 0)
    throw std::runtime_error("cannot listen on this address");
  set_options(listener_);
  sockaddr_in four{};
  sockaddr_in6 six_bound{};
  if (six) std::memcpy(&six_bound, &address.value, sizeof six_bound);
  else std::memcpy(&four, &address.value, sizeof four);
  return ntohs(six ? six_bound.sin6_port : four.sin_port);
}

void Loop::accept_all() {
  while (true) {
    const int socket = accept(listener_, nullptr, nullptr);
    if (socket < 0) return;
    if (!census_.enter()) {
      close(socket);
      continue;
    }
    set_options(socket);
    Loop* least = this;
    for (Loop* other : others_)
      if (other->load_ < least->load_) least = other;
    ++least->load_;
    if (least == this) adopt(socket);
    else least->post([least, socket] { least->adopt(socket); });
  }
}

void Loop::adopt(int socket) {
  if (!server_tls_) {  // Without a valid revocation list, nobody can be checked
    close(socket);
    census_.leave();
    --load_;
    return;
  }
  const uint64_t id = next_id_++;
  connections_.emplace(id, std::make_unique<Connection>(*this, id, socket, true));
}

void Loop::post(std::function<void()> action) {
  {
    const std::lock_guard lock(mutex_);
    posted_.push_back(std::move(action));
  }
  // If the pipe is full, the loop will wake up anyway
  if (write(wake_[1], "", 1) < 0 && errno != EAGAIN) std::fputs("cannot wake a thread\n", stderr);
}

void Loop::run_posted() {
  std::array<char, 64> unused;
  while (read(wake_[0], unused.data(), unused.size()) > 0) {
  }
  std::vector<std::function<void()>> actions;
  {
    const std::lock_guard lock(mutex_);
    actions.swap(posted_);
  }
  for (const auto& action : actions) action();
}

void Loop::respond(Reply reply, Response response) {
  const auto found = connections_.find(reply.connection);
  if (found != connections_.end()) found->second->respond(reply.stream, std::move(response));
}

void Loop::send(const std::string& host, int port, const std::string& server_id,
                Request request, Receiver receiver) {
  const bool six = host.find(':') != std::string::npos;
  const std::string address = (six ? "[" + host + "]" : host) + ":" + std::to_string(port);
  for (auto& [id, connection] : connections_) {
    if (connection->server() || !connection->usable() || connection->address != address ||
        connection->expected() != server_id)
      continue;
    if (connection->waiting() >= limits_.waiting)
      return receiver(problem(503, "NF_CONGESTION", {{"retry-after", "1"}}));
    return connection->send(std::move(request), std::move(receiver));
  }
  const Address target = read_address(host, port);
  const int socket = client_tls_ ? ::socket(target.value.ss_family, SOCK_STREAM, 0) : -1;
  if (socket < 0) return receiver(std::nullopt);
  set_options(socket);
  if (connect(socket, target.get(), target.length) != 0 && errno != EINPROGRESS) {
    close(socket);
    return receiver(std::nullopt);
  }
  const uint64_t id = next_id_++;
  auto connection = std::make_unique<Connection>(*this, id, socket, false, server_id);
  connection->address = address;
  Connection& added = *connections_.emplace(id, std::move(connection)).first->second;
  added.send(std::move(request), std::move(receiver));
}

// A certificate is replaced before it ends, and this program goes on with the new one. Open
// connections keep the old one until they end.
void Loop::reload_files() {
  const std::string revoked = file_state(files_.revoked);
  const std::string holder = file_state(files_.certificate) + "/" + file_state(files_.key);
  if (revoked == revoked_state_ && holder == holder_state_) return;
  if (holder != holder_state_) {
    holder_state_ = holder;
    try {
      Holder fresh = load_holder(files_);
      // The audit log and every decision use this name, so it cannot change now
      if (read_identity(fresh.certificate.get()) != self_)
        throw std::runtime_error("the certificate is for another function");
      holder_ = std::move(fresh);
    } catch (const std::runtime_error& error) {
      // Two files cannot be replaced in one step, so this can happen in between
      std::fprintf(stderr, "the old certificate stays in use: %s\n", error.what());
    }
  }
  const bool list_changed = revoked != revoked_state_;
  revoked_state_ = revoked;
  if (list_changed) proofs_.reload();
  try {
    server_tls_ = make_tls(holder_, authority_.get(), files_.revoked, true);
    client_tls_ = make_tls(holder_, authority_.get(), files_.revoked, false);
  } catch (const std::runtime_error&) {
    // Without a valid list, nobody can be checked, so nobody gets a new connection
    server_tls_.reset();
    client_tls_.reset();
  }
  for (auto& [id, connection] : connections_) connection->finish_if_revoked(proofs_);
}

void Loop::run(const std::function<bool()>& stop) {
  Clock::time_point next = Clock::now();
  bool busy = false;
  while (!stop()) {
    // ``poll`` leaves out a listener that does not exist
    std::vector<pollfd> sockets = {{listener_, POLLIN, 0}, {wake_[0], POLLIN, 0}};
    std::vector<uint64_t> ids = {0, 0};
    for (const auto& [id, connection] : connections_) {
      sockets.push_back({connection->socket(), connection->wanted(), 0});
      ids.push_back(id);
    }
    const auto wait = std::chrono::ceil<std::chrono::milliseconds>(next - Clock::now()).count();
    const int timeout = busy ? 0 : static_cast<int>(std::clamp<long long>(wait, 0, 1'000));
    if (poll(sockets.data(), static_cast<nfds_t>(sockets.size()), timeout) < 0 &&
        errno != EINTR)
      throw std::runtime_error("cannot wait for the network");
    const auto now = Clock::now();
    if (now >= next_reload_) {
      next_reload_ = now + std::chrono::seconds(1);
      reload_files();
    }
    while (!timers_.empty() && timers_.begin()->first <= now)
      timers_.extract(timers_.begin()).mapped()();
    if (sockets[1].revents) run_posted();
    if (sockets[0].revents) accept_all();
    for (std::size_t i = 2; i < sockets.size(); ++i) {
      Connection& connection = *connections_.at(ids[i]);
      if (sockets[i].revents || connection.busy()) connection.on_ready(sockets[i].revents);
    }
    next = now + std::chrono::seconds(1);
    if (!timers_.empty()) next = std::min(next, timers_.begin()->first);
    // A new connection may appear while this runs. The map keeps the others in place
    for (auto& [id, connection] : connections_) {
      next = std::min(next, connection->check_time(now));
      connection->flush();
    }
    busy = false;
    std::erase_if(connections_, [](const auto& item) { return item.second->closed(); });
    for (const auto& [id, connection] : connections_) busy |= connection->busy();
  }
  timers_.clear();
  for (auto& [id, connection] : connections_) connection->finish();
}

}  // namespace sba
