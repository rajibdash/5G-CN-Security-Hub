// Author: Rajib Dash
// Description: The producer and the proxy, with the same paths and answers as sba_service.py.
#include "sba/services.hpp"

#include <cstdio>

namespace sba {
namespace {

constexpr const char* kProof = "3gpp-sbi-client-credentials";
constexpr const char* kTarget = "3gpp-sbi-target-apiroot";
constexpr const char* kNotice = "/lab-callback/v1/nf-status";
constexpr const char* kWindows = "/lab-signaling/v1/windows";
constexpr std::string_view kInstances = "/nnrf-nfm/v1/nf-instances/";

std::optional<std::string> find(const Fields& fields, const std::string& name) {
  const auto found = fields.find(name);
  return found == fields.end() ? std::nullopt : std::optional(found->second);
}

std::string without_query(const std::string& path) { return path.substr(0, path.find('?')); }

// Return the first part of a path such as /nudm-sdm/v2/...
std::string first_part(const std::string& path) {
  if (path.empty() || path[0] != '/') return "";
  return path.substr(1, path.find('/', 1) - 1);
}

// Return the token after "Bearer ", in any case, or nothing.
std::string bearer(const std::string& value) {
  constexpr std::string_view scheme = "bearer ";
  if (value.size() < scheme.size()) return "";
  for (std::size_t i = 0; i < scheme.size(); ++i)
    if ((i + 1 == scheme.size() ? value[i] : value[i] | 0x20) != scheme[i]) return "";
  return value.substr(scheme.size());
}

}  // namespace

double wall_clock() {
  return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

double steady_clock() {
  return std::chrono::duration<double>(Clock::now().time_since_epoch()).count();
}

Response read_notice(const Identity& caller, const Request& request, const std::string& nrf_id,
                     const std::function<void(const std::string&, bool)>& changed) {
  if (caller.id != nrf_id) return problem(403);
  try {
    const Json notice = parse_json(request.body);
    const auto uri = notice.at("nfInstanceUri").get<std::string>();
    const auto event = notice.at("event").get<std::string>();
    if (request.method == "POST" && uri.starts_with(kInstances) &&
        is_uuid4(uri.substr(kInstances.size())) &&
        (event == "NF_DEREGISTERED" || event == "NF_REGISTERED")) {
      changed(uri.substr(kInstances.size()), event == "NF_DEREGISTERED");
      return {204};
    }
  } catch (const BadInput&) {
  } catch (const Json::exception&) {
  }
  return problem(400, "MANDATORY_IE_INCORRECT");
}

Response ProducerService::handle(const Identity& caller, const Request& request) {
  const std::string path = without_query(request.path);
  const ProducerPolicy& policy = check_.policy();
  if (path == kNotice)
    return read_notice(caller, request, policy.nrf_id, [this](const auto& id, bool isolated) {
      check_.isolation_changed(id, isolated);
    });
  const std::string service = first_part(path);
  const auto contents = contents_.find(service);
  if (contents == contents_.end()) return problem(404, "RESOURCE_URI_STRUCTURE_NOT_FOUND");
  ProducerRequest asked{caller, bearer(find(request.headers, "authorization").value_or("")),
                        service, "", find(request.headers, kProof)};
  try {
    const Fields query = parse_query(
        path.size() < request.path.size() ? request.path.substr(path.size() + 1) : "");
    asked.slice = read_slice(find(query, "single-nssai").value_or(""));
  } catch (const BadInput&) {
    return problem(400, "MANDATORY_QUERY_PARAM_INCORRECT");
  }
  std::string reason = "policy_allow";
  bool allowed = true;
  try {
    check_.check(asked, wall_clock());
  } catch (const Refused& error) {
    reason = error.what();
    allowed = false;
  }
  try {
    audit_.append("service_request", caller.id, policy.self.id, allowed, reason);
  } catch (const std::runtime_error& error) {
    std::fprintf(stderr, "%s\n", error.what());
    return {500};  // No record, no access
  }
  if (!allowed) return refusal(reason, "/" + service, service, asked.proof.has_value());
  if (request.method != "GET") return problem(405);
  for (const auto& [end, content] : contents->second)
    if (path.ends_with(end)) return answer(200, content);
  return problem(404, "DATA_NOT_FOUND");
}

Response ProxyService::windows() {
  Json functions = Json::array();
  for (const auto& [id, counts] : check_.finish_window())
    functions.push_back({{"nfInstanceId", id}, {"nfType", counts.function.type},
                         {"plmn", counts.function.plmn}, {"requests", counts.requests},
                         {"refusals", counts.refusals}, {"unusual", counts.unusual}});
  return answer(200, {{"functions", functions}});
}

void ProxyService::handle(const Identity& caller, Request request, Reply reply) {
  if (request.path == kNotice)
    return loop_.respond(reply, read_notice(caller, request, nrf_id_,
                                            [this](const auto& id, bool isolated) {
                                              check_.isolation_changed(id, isolated);
                                            }));
  if (request.path == kWindows)
    return loop_.respond(reply, caller.id != hub_id_       ? problem(403)
                                : request.method != "POST" ? problem(405)
                                                           : windows());
  // The caller can only choose among the addresses that the operator listed
  const auto route = routes_.find(find(request.headers, kTarget).value_or(""));
  if (route == routes_.end()) return loop_.respond(reply, problem(400, "MANDATORY_IE_INCORRECT"));
  const std::string type = route->second.type;
  const std::string path = without_query(request.path), service = first_part(path);
  const auto proof = find(request.headers, kProof);
  try {
    check_.check(caller, proof, steady_clock());
  } catch (const Refused& error) {
    Response refused = refusal(error.what(), path, "", proof.has_value());
    check_.count(caller, type, service, refused.status == 403);
    return loop_.respond(reply, std::move(refused));
  }
  // Everything else, such as a forwarding header that the caller made up, is dropped
  Request onward{std::move(request.method), std::move(request.path), {}, std::move(request.body)};
  for (const char* name : {"authorization", kProof, "content-type", "accept"})
    if (auto value = find(request.headers, name)) onward.headers[name] = std::move(*value);
  loop_.send(route->second.host, route->second.port, route->second.id, std::move(onward),
             [this, caller, type, service, reply](std::optional<Response> response) {
               const bool refused =
                   response && (response->status == 401 || response->status == 403);
               check_.count(caller, type, service, refused);
               if (!response) response = problem(504, "TARGET_NF_NOT_REACHABLE");
               response->headers.erase("content-length");
               loop_.respond(reply, std::move(*response));
             });
}

}  // namespace sba
