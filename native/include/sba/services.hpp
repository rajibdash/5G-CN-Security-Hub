// Author: Rajib Dash
// Description: The proxy, the UDM, and the NRF as services, with the same answers as in Python.
#pragma once

#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "sba/audit.hpp"
#include "sba/checks.hpp"
#include "sba/http2.hpp"
#include "sba/nrf.hpp"
#include "sba/subscribers.hpp"

namespace sba {

constexpr const char* kProof = "3gpp-sbi-client-credentials";
constexpr const char* kNotice = "/lab-callback/v1/nf-status";

double wall_clock();    // Seconds since 1970, for tokens
double steady_clock();  // Seconds that never go back, for rates

std::optional<std::string> find_field(const Fields& fields, const std::string& name);
std::string without_query(const std::string& path);

// Return the first part of a path such as /nudm-sdm/v2/...
std::string first_part(const std::string& path);

// Return the token after "Bearer ", in any case, or nothing.
std::string bearer(const std::string& value);

// Return whether the body claims to have this form, whatever parameters follow.
bool has_type(const Request& request, std::string_view type);

// Return a member that must be a text and not empty.
std::string required_text(const Json& object, const char* name);

// Take a notice about an isolation, but only from the NRF.
Response read_notice(const Identity& caller, const Request& request, const std::string& nrf_id,
                     const std::function<void(const std::string&, bool)>& changed);

// A UDM: authentication results, registrations of AMFs, and data. See udm_service.py.
// Several threads may use it. They check tokens and certificates at the same time. One lock
// covers the decision, its audit record, and the change.
class UdmService {
 public:
  // The answer for each kind of data, such as am-data. It is the same for every subscriber.
  using Contents = std::map<std::string, Json>;

  UdmService(ProducerCheck& check, SubscriberRegister& subscribers, AuditLog& audit,
             Contents contents)
      : check_(check), register_(subscribers), audit_(audit), contents_(std::move(contents)) {}

  Response handle(const Identity& caller, const Request& request, double now);

 private:
  Response confirm(const Identity& caller, const Request& request, const std::string& supi,
                   double now);
  Response registration(const Identity& caller, const Request& request,
                        const std::string& supi, const std::string& access, double now);
  Response data(const Identity& caller, const Request& request, const std::string& supi,
                const std::string& name, double now);

  // Run every check for a request, record the result, and only then carry out the change.
  // Throw Refused after the record of a refusal.
  void check(const Identity& caller, const Request& request, std::optional<std::string> slice,
             double now, const ProducerCheck::Rule& rule,
             const std::function<void()>& change = nullptr);

  // Refuse a method, but tell that only to a function that may use the service.
  Response no_such_method(const Identity& caller, const Request& request, double now);

  std::mutex mutex_;  // For the isolations in ``check_``, and for ``register_``
  ProducerCheck& check_;
  SubscriberRegister& register_;
  AuditLog& audit_;
  const Contents contents_;
};

struct Route {
  std::string type;
  std::string host;
  int port;
  std::string id;
};

// Tells other functions that one was isolated or is back. Only the newest state counts. It
// is sent again until the receiver confirms it, and a dead receiver does not delay others.
// Any thread may call it. The thread of ``loop`` does the work, in the order of the calls.
class Notifier {
 public:
  Notifier(Loop& loop, const std::vector<Route>& receivers);

  void changed(const std::string& id, bool isolated);

  // Tell a receiver that has restarted the state of every function. It may have missed that
  // an isolation has ended, if the NRF was restarted too.
  void resend(const std::string& receiver, const NrfCheck::States& states);

 private:
  struct Receiver {
    Route route;
    std::map<std::string, bool> pending = {};
    bool sending = false;
  };
  void send(Receiver& receiver);

  Loop& loop_;
  std::map<std::string, Receiver> receivers_;
};

// Registration, discovery, tokens, and isolation. See NrfService in sba_service.py.
class NrfService {
 public:
  // ``registered`` is told each function that registers.
  NrfService(NrfCheck& nrf, AuditLog& audit, std::string hub_id,
             std::function<void(const std::string&)> registered)
      : nrf_(nrf), audit_(audit), hub_id_(std::move(hub_id)),
        registered_(std::move(registered)) {}

  Response handle(const Identity& caller, const Request& request, double now);

 private:
  Response manage(const Identity& caller, const Request& request, const std::string& id);
  Response discover(const Identity& caller, const std::string& query,
                    const std::optional<std::string>& proof, double now);
  Response token(const Identity& caller, const Request& request,
                 const std::optional<std::string>& proof, double now);
  Response isolate(const Identity& caller, const std::string& method, const std::string& query,
                   const std::string& id);

  // Run a decision and record its outcome before the result leaves the NRF.
  template <class Action>
  auto recorded(const std::string& event, const std::string& subject,
                const std::string& target, Action action);

  NrfCheck& nrf_;
  AuditLog& audit_;
  const std::string hub_id_;
  const std::function<void(const std::string&)> registered_;
};

// Forwards requests to known functions, and only to those. Each thread has its own, because
// an answer returns to the thread that sent the request. They share the ``ProxyCheck``.
class ProxyService {
 public:
  ProxyService(ProxyCheck& check, Loop& loop, std::string nrf_id, std::string hub_id,
               const std::map<std::string, Route>& routes)
      : check_(check), loop_(loop), nrf_id_(std::move(nrf_id)), hub_id_(std::move(hub_id)),
        routes_(routes) {}

  void handle(const Identity& caller, Request request, Reply reply);

 private:
  Response windows();

  ProxyCheck& check_;
  Loop& loop_;
  const std::string nrf_id_, hub_id_;
  const std::map<std::string, Route>& routes_;
};

}  // namespace sba
