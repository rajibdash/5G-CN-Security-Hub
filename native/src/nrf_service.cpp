// Author: Rajib Dash
// Description: The NRF over HTTP/2: registration, discovery, tokens, isolation, and notices.
#include <algorithm>

#include "sba/services.hpp"

namespace sba {
namespace {

constexpr std::string_view kInstances = "/nnrf-nfm/v1/nf-instances/";
constexpr std::string_view kIsolation = "/lab-isolation/v1/functions/";
constexpr std::chrono::milliseconds kRetry{1'000};
const Fields kNoStore = {{"cache-control", "no-store"}, {"pragma", "no-cache"}};

// Return the id after a certain start of the path, or nothing.
std::optional<std::string> id_after(const std::string& path, std::string_view start) {
  if (!path.starts_with(start)) return std::nullopt;
  std::string id = path.substr(start.size());
  // The same shape as in Python. Whether it is known is another question
  const bool good = id.size() == 36 && std::all_of(id.begin(), id.end(), [](char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == '-';
  });
  return good ? std::optional(std::move(id)) : std::nullopt;
}

bool is_word(std::string_view text, std::string_view more) {
  return !text.empty() && std::all_of(text.begin(), text.end(), [more](char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           more.find(c) != std::string_view::npos;
  });
}

// The type goes into the audit log, so it must not contain just anything.
bool is_type(std::string_view text) { return text.size() <= 64 && is_word(text, "_-"); }

// Return whether the text is one service or more, with one space between them.
bool is_scope(std::string_view text) {
  while (true) {
    const auto end = text.find(' ');
    if (!is_word(text.substr(0, end), "_:-")) return false;
    if (end == std::string_view::npos) return true;
    text.remove_prefix(end + 1);
  }
}

std::string required(const Fields& fields, const char* name) {
  const auto found = fields.find(name);
  if (found == fields.end()) throw BadInput("a field is missing");
  return found->second;
}

Response token_error(const char* code) { return answer(400, {{"error", code}}, kNoStore); }

// Return the part of a profile that says where each of the services is. The scheme is always
// https: a function of this lab has no port without TLS.
Json reach(const std::string& id, const std::optional<NfAddress>& address, std::string_view services) {
  if (!address) return Json::object();
  Json list = Json::array();
  std::set<std::string> seen;
  while (true) {
    const auto end = services.find(' ');
    const std::string name(services.substr(0, end));
    if (seen.insert(name).second) {
      const auto found = address->versions.find(name);
      const std::string version = found == address->versions.end() ? "1.0.0" : found->second;
      list.push_back({{"serviceInstanceId", id + "-" + name},
                      {"serviceName", name},
                      {"versions", Json::array({{{"apiVersionInUri", "v" + version.substr(0, version.find('.'))},
                                                 {"apiFullVersion", version}}})},
                      {"scheme", "https"},
                      {"nfServiceStatus", "REGISTERED"},
                      {"fqdn", address->host},
                      {"ipEndPoints", Json::array({{{"port", address->port}}})}});
    }
    if (end == std::string_view::npos) break;
    services.remove_prefix(end + 1);
  }
  return {{"fqdn", address->host}, {"nfServices", list}};
}

// Return the ``sub`` of a proof without checking it. Use it only to refuse.
Json unverified_subject(const std::string& proof) {
  try {
    return read_token(proof).claims.value("sub", Json());
  } catch (const BadInput&) {
    return {};
  }
}

}  // namespace

Notifier::Notifier(Loop& loop, const std::vector<Route>& receivers) : loop_(loop) {
  for (const auto& route : receivers) receivers_.emplace(route.id, Receiver{route});
}

void Notifier::changed(const std::string& id, bool isolated) {
  loop_.post([this, id, isolated] {
    for (auto& [name, receiver] : receivers_) {
      receiver.pending[id] = isolated;
      send(receiver);
    }
  });
}

void Notifier::resend(const std::string& name, const NrfCheck::States& states) {
  if (!receivers_.contains(name)) return;
  loop_.post([this, name, states] {
    Receiver& receiver = receivers_.at(name);
    for (const auto& [id, isolated] : states) receiver.pending[id] = isolated;
    send(receiver);
  });
}

// Send the first state that waits. The next one follows when this one has an answer.
void Notifier::send(Receiver& receiver) {
  if (receiver.sending || receiver.pending.empty()) return;
  receiver.sending = true;
  const auto [id, isolated] = *receiver.pending.begin();
  const Json body = {{"event", isolated ? "NF_DEREGISTERED" : "NF_REGISTERED"},
                     {"nfInstanceUri", std::string(kInstances) + id}};
  loop_.send(receiver.route.host, receiver.route.port, receiver.route.id,
             {"POST", kNotice, {{"content-type", "application/json"}}, body.dump()},
             [this, &receiver, id, isolated](std::optional<Response> response) {
               receiver.sending = false;
               if (!response || response->status != 204)
                 return loop_.after(kRetry, [this, &receiver] { send(receiver); });
               // It may have changed while the notice was on its way
               const auto place = receiver.pending.find(id);
               if (place != receiver.pending.end() && place->second == isolated)
                 receiver.pending.erase(place);
               send(receiver);
             });
}

template <class Action>
auto NrfService::recorded(const std::string& event, const std::string& subject,
                          const std::string& target, Action action) {
  try {
    auto result = action();
    audit_.append(event, subject, target, true, "policy_allow");
    return result;
  } catch (const Refused& error) {
    audit_.append(event, subject, target, false, error.what());
    throw;
  }
}

Response NrfService::handle(const Identity& caller, const Request& request, double now) {
  const std::string path = without_query(request.path);
  const std::string query =
      request.path.substr(std::min(request.path.size(), path.size() + 1));
  const auto proof = find_field(request.headers, kProof);
  try {
    if (request.method == "POST" && path == "/oauth2/token")
      return token(caller, request, proof, now);
    if (request.method == "GET" && path == "/nnrf-disc/v1/nf-instances")
      return discover(caller, query, proof, now);
    if (const auto id = id_after(path, kInstances)) return manage(caller, request, *id);
    if (const auto id = id_after(path, kIsolation))
      return isolate(caller, request.method, query, *id);
  } catch (const Refused& error) {
    return refusal(error.what(), path, "", proof.has_value());
  } catch (const BadInput&) {
    return problem(400, "MANDATORY_IE_INCORRECT");
  }
  return problem(404, "RESOURCE_URI_STRUCTURE_NOT_FOUND");
}

// Register or deregister the caller itself, and nobody else.
Response NrfService::manage(const Identity& caller, const Request& request,
                            const std::string& id) {
  if (id != caller.id)
    recorded("nf_register", caller.id, id, []() -> bool {
      throw Refused("registration_of_another_function");
    });
  const auto known = [&] {
    nrf_.known(caller);
    return true;
  };
  if (request.method == "DELETE") {
    recorded("nf_deregister", caller.id, "NRF", known);
    nrf_.leave(caller.id);
    return {204};
  }
  if (request.method != "PUT") return problem(405);
  const Json profile = parse_json(request.body);
  if (!profile.is_object() || profile.value("nfInstanceId", Json()) != caller.id ||
      profile.value("nfType", Json()) != caller.type ||
      profile.value("nfStatus", Json()) != "REGISTERED")
    throw BadInput("expected the caller's own profile");
  recorded("nf_register", caller.id, "NRF", known);
  const bool is_new = nrf_.arrive(caller.id);
  if (registered_) registered_(caller.id);
  // Slices and services in the request are ignored: the operator's profile decides
  Fields headers;
  if (is_new) headers["location"] = std::string(kInstances) + id;
  return answer(is_new ? 201 : 200,
                {{"nfInstanceId", id}, {"nfType", caller.type}, {"nfStatus", "REGISTERED"}},
                std::move(headers));
}

// Return the producers that the consumer may use, for one service. The slice is optional in
// TS 29.510. Without it, any slice of the consumer counts.
Response NrfService::discover(const Identity& caller, const std::string& query,
                              const std::optional<std::string>& proof, double now) {
  const Fields fields = parse_query(query);
  const std::string type = required(fields, "target-nf-type");
  if (!is_type(type)) throw BadInput("expected a type");
  const std::string service = required(fields, "service-names");
  std::optional<std::string> slice;
  if (const auto text = find_field(fields, "snssais")) slice = read_slice(*text);
  const std::string claimed = required(fields, "requester-nf-type");
  std::vector<std::string> found;
  try {
    found = recorded("nf_discover", caller.id, type, [&] {
      return nrf_.discover(caller, type, service, slice, proof, claimed, now);
    });
  } catch (const Refused& error) {
    if (std::string_view(error.what()) != "no_authorized_producer") throw;
  }
  Json instances = Json::array();
  for (const auto& id : found) {
    Json item = {{"nfInstanceId", id}, {"nfType", type}, {"nfStatus", "REGISTERED"}};
    item.update(reach(id, nrf_.address(id), service));
    instances.push_back(std::move(item));
  }
  return answer(200, {{"validityPeriod", nrf_.policy().token_lifetime_s},
                      {"nfInstances", instances}});
}

// Issue a token, or return an OAuth 2.0 error (TS 29.510 clause 5.4.2.2).
Response NrfService::token(const Identity& caller, const Request& request,
                           const std::optional<std::string>& proof, double now) {
  if (find_field(request.headers, "content-type") != "application/x-www-form-urlencoded")
    return problem(415);
  TokenRequest asked;
  try {
    const Fields fields = parse_query(request.body);
    if (required(fields, "grant_type") != "client_credentials")
      return token_error("unsupported_grant_type");
    const Json consumer = proof ? unverified_subject(*proof) : Json(caller.id);
    if (consumer != required(fields, "nfInstanceId")) return token_error("invalid_client");
    asked.scope = required(fields, "scope");
    asked.target = find_field(fields, "targetNfInstanceId");
    // The type may be left out when the request names one producer
    if (const auto type = find_field(fields, "targetNfType")) asked.nf_type = *type;
    else if (asked.target) asked.nf_type = nrf_.nf_type(*asked.target).value_or("unknown");
    if (!is_scope(asked.scope) || !is_type(asked.nf_type))
      throw BadInput("expected a scope and a type");
    if (const auto text = find_field(fields, "targetSnssaiList")) asked.slice = read_slice(*text);
    if (const auto text = find_field(fields, "targetPlmn"))
      asked.plmn = read_plmn(parse_json(*text));
    if (const auto text = find_field(fields, "requesterPlmn"))
      asked.claimed_plmn = read_plmn(parse_json(*text));
    asked.claimed_type = find_field(fields, "nfType");
    asked.proof = proof;
  } catch (const BadInput&) {
    return token_error("invalid_request");
  }
  try {
    const std::string text = recorded("token_request", caller.id, asked.nf_type, [&] {
      return nrf_.token(caller, asked, now);
    });
    return answer(200, {{"access_token", text}, {"token_type", "Bearer"},
                        {"expires_in", nrf_.policy().token_lifetime_s}, {"scope", asked.scope}},
                  kNoStore);
  } catch (const Refused& error) {
    const std::string_view reason = error.what();
    if (reason.starts_with("proof_")) throw;
    if (reason == "no_authorized_producer" || reason == "slice_not_allowed")
      return token_error("invalid_scope");
    return token_error(reason == "claims_do_not_match_certificate" ? "invalid_client"
                                                                   : "unauthorized_client");
  }
}

// Follow the Hub, and only the Hub.
Response NrfService::isolate(const Identity& caller, const std::string& method,
                             const std::string& query, const std::string& id) {
  const bool release = method == "DELETE";
  const std::string event = release ? "nf_release" : "nf_isolate";
  if (caller.id != hub_id_)
    recorded(event, caller.id, id, []() -> bool { throw Refused("not_the_hub"); });
  if (!release && method != "PUT") return problem(405);
  if (!query.empty() && query != "operator=true")
    throw BadInput("a misspelled word must not change the meaning");
  // The change comes first, so that a failing log does not keep a function connected
  try {
    recorded(event, caller.id, id, [&] {
      if (release) nrf_.release(id);
      else if (!nrf_.isolate(id, query.empty())) throw Refused("limit_for_automatic_isolation");
      return true;
    });
  } catch (const Refused&) {
    return answer(200, {{"isolated", false}});
  }
  return release ? Response{204} : answer(200, {{"isolated", true}});
}

}  // namespace sba
