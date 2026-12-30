// Author: Rajib Dash
// Description: The producer and the proxy, with the same paths and answers as sba_service.py.
#pragma once

#include <functional>
#include <map>
#include <string>
#include <vector>

#include "sba/audit.hpp"
#include "sba/checks.hpp"
#include "sba/http2.hpp"

namespace sba {

double wall_clock();    // Seconds since 1970, for tokens
double steady_clock();  // Seconds that never go back, for rates

// Take a notice about an isolation, but only from the NRF.
Response read_notice(const Identity& caller, const Request& request, const std::string& nrf_id,
                     const std::function<void(const std::string&, bool)>& changed);

// Answers fixed content after the producer's checks.
class ProducerService {
 public:
  // For each service, the content for paths with a certain end.
  using Contents = std::map<std::string, std::vector<std::pair<std::string, Json>>>;

  ProducerService(ProducerCheck& check, AuditLog& audit, Contents contents)
      : check_(check), audit_(audit), contents_(std::move(contents)) {}

  Response handle(const Identity& caller, const Request& request);

 private:
  ProducerCheck& check_;
  AuditLog& audit_;
  Contents contents_;
};

struct Route {
  std::string type;
  std::string host;
  int port;
  std::string id;
};

// Forwards requests to known functions, and only to those.
class ProxyService {
 public:
  ProxyService(ProxyCheck& check, Loop& loop, std::string nrf_id, std::string hub_id,
               std::map<std::string, Route> routes)
      : check_(check), loop_(loop), nrf_id_(std::move(nrf_id)), hub_id_(std::move(hub_id)),
        routes_(std::move(routes)) {}

  void handle(const Identity& caller, Request request, Reply reply);

 private:
  Response windows();

  ProxyCheck& check_;
  Loop& loop_;
  const std::string nrf_id_, hub_id_;
  const std::map<std::string, Route> routes_;
};

}  // namespace sba
