// Author: Rajib Dash
// Description: A UDM: authentication results, registrations of AMFs, and data of subscribers.
#include <algorithm>

#include "sba/services.hpp"

namespace sba {
namespace {

constexpr const char* kFirstAccess = "amf-3gpp-access";
constexpr const char* kSecondAccess = "amf-non-3gpp-access";

// Split a path at each slash. The part before the first one is not included.
std::vector<std::string> split(const std::string& path) {
  std::vector<std::string> parts;
  if (!path.starts_with('/')) return parts;
  std::size_t start = 1;
  while (true) {
    const auto end = path.find('/', start);
    parts.push_back(path.substr(start, end - start));
    if (end == std::string::npos) return parts;
    start = end + 1;
  }
}

bool is_supi(const std::string& text) {
  const std::string_view digits = std::string_view(text).substr(std::min<std::size_t>(5, text.size()));
  return text.starts_with("imsi-") && digits.size() >= 5 && digits.size() <= 15 &&
         is_digits(digits);
}

bool is_data_name(const std::string& text) {
  return !text.empty() && text[0] != '-' && std::all_of(text.begin(), text.end(), [](char c) {
    return (c >= 'a' && c <= 'z') || c == '-';
  });
}

// Return whether the text looks like 5G:mnc001.mcc001.3gppnetwork.org.
bool is_network_name(std::string_view text) {
  return text.size() == 32 && text.starts_with("5G:mnc") && is_digits(text.substr(6, 3)) &&
         text.substr(9, 4) == ".mcc" && is_digits(text.substr(13, 3)) &&
         text.substr(16) == ".3gppnetwork.org";
}

Json read_object(const std::string& body) {
  Json value = parse_json(body);
  if (!value.is_object()) throw BadInput("expected an object");
  return value;
}

// Read an AuthEvent. Every member that TS 29.503 requires has to be there.
AuthEvent read_event(const Json& value) {
  const std::string network = required_text(value, "servingNetworkName");
  required_text(value, "authType");
  const auto success = value.find("success"), removal = value.find("authRemovalInd");
  // Removing a result is another operation, and it is not supported here
  if (success == value.end() || !success->is_boolean() || !is_network_name(network) ||
      (removal != value.end() && *removal != Json(false)))
    throw BadInput("expected an authentication event");
  return {required_text(value, "nfInstanceId"), success->get<bool>(),
          read_time(required_text(value, "timeStamp")), network};
}

// Read the name of an AMF: its network and its number.
Guami read_guami(const Json& value) {
  const auto found = value.find("guami");
  if (found == value.end() || !found->is_object() || found->size() != 2 ||
      !found->contains("plmnId"))
    throw BadInput("expected a GUAMI");
  std::string number = required_text(*found, "amfId");
  if (number.size() != 6 ||
      number.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
    throw BadInput("expected a GUAMI");
  std::transform(number.begin(), number.end(), number.begin(),
                 [](char c) { return c >= 'A' && c <= 'F' ? static_cast<char>(c + 32) : c; });
  return {read_plmn(found->at("plmnId")), number};
}

// Read an AMF's registration. Every member that TS 29.503 requires has to be there.
AmfRegistration read_registration(const Json& value, const std::string& access) {
  required_text(value, "deregCallbackUri");
  required_text(value, "ratType");
  if (access == kSecondAccess) required_text(value, "imsVoPs");
  if (value.contains("purgeFlag"))  // TS 29.503 allows it only when an AMF deregisters
    throw BadInput("a registration cannot end itself");
  return {required_text(value, "amfInstanceId"), read_guami(value)};
}

}  // namespace

Response UdmService::handle(const Identity& caller, const Request& request, double now) {
  const std::string path = without_query(request.path);
  if (path == kNotice)
    return read_notice(caller, request, check_.policy().nrf_id,
                       [this](const auto& id, bool isolated) {
                         const std::lock_guard lock(mutex_);
                         // First what works without a file. If one fails, the NRF asks again
                         register_.isolation_changed(id, isolated);
                         check_.isolation_changed(id, isolated);
                       });
  // Only one spelling of each path is valid, so that no filter can be led around
  const auto parts = split(path);
  const auto is = [&parts](std::size_t size, const char* service, const char* version) {
    return parts.size() == size && parts[0] == service && parts[1] == version &&
           is_supi(parts[2]);
  };
  try {
    if (is(4, "nudm-ueau", "v1") && parts[3] == "auth-events")
      return confirm(caller, request, parts[2], now);
    if (is(5, "nudm-uecm", "v1") && parts[3] == "registrations" &&
        (parts[4] == kFirstAccess || parts[4] == kSecondAccess))
      return registration(caller, request, parts[2], parts[4], now);
    if (is(4, "nudm-sdm", "v2") && is_data_name(parts[3]))
      return data(caller, request, parts[2], parts[3], now);
  } catch (const Refused& error) {
    return refusal(error.what(), "/" + parts[0], parts[0], request.headers.contains(kProof));
  }
  return problem(404, "RESOURCE_URI_STRUCTURE_NOT_FOUND");
}

void UdmService::check(const Identity& caller, const Request& request,
                       std::optional<std::string> slice, double now,
                       const ProducerCheck::Rule& rule, const std::function<void()>& change) {
  const ProducerRequest asked{
      caller, bearer(find_field(request.headers, "authorization").value_or("")),
      first_part(request.path), std::move(slice), find_field(request.headers, kProof)};
  const std::string& own = check_.policy().self.id;
  std::unique_lock lock(mutex_, std::defer_lock);
  try {
    const ProducerCheck::Proven proven = check_.verify(asked, now);
    lock.lock();
    check_.decide(caller, proven, rule);
  } catch (const Refused& error) {
    audit_.append("service_request", caller.id, own, false, error.what());
    throw;
  }
  audit_.append("service_request", caller.id, own, true, "policy_allow");
  if (change) change();
}

Response UdmService::no_such_method(const Identity& caller, const Request& request,
                                    double now) {
  check(caller, request, {}, now, nullptr);
  return problem(405);
}

// Take the result of an authentication.
Response UdmService::confirm(const Identity& caller, const Request& request,
                             const std::string& supi, double now) {
  if (request.method != "POST") return no_such_method(caller, request, now);
  if (!has_type(request, "application/json")) return problem(415);
  Json body;
  AuthEvent event;
  try {
    body = read_object(request.body);
    event = read_event(body);
  } catch (const BadInput&) {
    return problem(400, "MANDATORY_IE_INCORRECT");
  }
  std::function<void()> change;
  check(caller, request, {}, now,
        [&](const Identity& who, double time) {
          change = register_.confirm(supi, event, who, time);
        },
        [&] { change(); });
  // The specification keeps one event for each subscriber and network
  std::string name = event.network;
  std::replace(name.begin(), name.end(), ':', '-');
  return answer(201, body, {{"location", "/nudm-ueau/v1/" + supi + "/auth-events/" + name}});
}

// Give a subscriber to an AMF, or take it back.
Response UdmService::registration(const Identity& caller, const Request& request,
                                  const std::string& supi, const std::string& access,
                                  double now) {
  const bool put = request.method == "PUT";
  if (!put && request.method != "PATCH") return no_such_method(caller, request, now);
  if (!has_type(request, put ? "application/json" : "application/merge-patch+json"))
    return problem(415);
  Json body;
  AmfRegistration claimed;
  try {
    body = read_object(request.body);
    if (put) claimed = read_registration(body, access);
    // Other changes than this one are not supported
    else if (body.size() != 2 || body.value("purgeFlag", Json()) != Json(true))
      throw BadInput("expected a deregistration");
    else claimed.guami = read_guami(body);
  } catch (const BadInput&) {
    return problem(400, "MANDATORY_IE_INCORRECT");
  }
  if (!put) {
    std::function<void()> change;
    check(caller, request, {}, now,
          [&](const Identity& who, double) {
            change = register_.deregister(supi, access, claimed.guami, who);
          },
          [&] { change(); });
    return {204};
  }
  std::function<bool()> change;
  bool is_new = false;
  check(caller, request, {}, now,
        [&](const Identity& who, double time) {
          change = register_.register_amf(supi, access, claimed, who, time);
        },
        [&] { is_new = change(); });
  if (!is_new) return answer(200, body);
  return answer(201, body,
                {{"location", "/nudm-uecm/v1/" + supi + "/registrations/" + access}});
}

// Return data of a subscriber.
Response UdmService::data(const Identity& caller, const Request& request,
                          const std::string& supi, const std::string& name, double now) {
  std::optional<std::string> slice;
  try {
    const Fields query = parse_query(request.path.substr(
        std::min(request.path.size(), without_query(request.path).size() + 1)));
    const auto text = find_field(query, "single-nssai");
    if (text || name == "sm-data") slice = read_slice(text.value_or(""));
  } catch (const BadInput&) {
    return problem(400, "MANDATORY_QUERY_PARAM_INCORRECT");
  }
  if (request.method != "GET") return no_such_method(caller, request, now);
  check(caller, request, slice, now, [&](const Identity& who, double time) {
    register_.read(supi, name, who, time);
  });
  const auto found = contents_.find(name);
  return found == contents_.end() ? problem(404, "DATA_NOT_FOUND") : answer(200, found->second);
}

}  // namespace sba
