// Author: Rajib Dash
// Description: The decisions of an NRF: who is known, who finds whom, tokens, and isolation.
#include "sba/nrf.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <iterator>
#include <sstream>

namespace sba {
namespace {

std::vector<std::string> words(const std::string& text) {
  std::vector<std::string> result;
  std::size_t start = 0;
  while (true) {
    const auto end = text.find(' ', start);
    result.push_back(text.substr(start, end - start));
    if (end == std::string::npos) return result;
    start = end + 1;
  }
}

bool is_service(const std::string& name) {
  return !name.empty() && std::all_of(name.begin(), name.end(), [](char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '_' || c == ':' || c == '-';
  });
}

bool is_host(const std::string& name) {
  const auto plain = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
  return !name.empty() && name.size() <= 253 && plain(name.front()) && plain(name.back()) &&
         std::all_of(name.begin(), name.end(),
                     [&](char c) { return plain(c) || c == '.' || c == '-'; });
}

// Return whether the text looks like 1.0.0.
bool is_version(const std::string& text) {
  int parts = 0;
  std::size_t start = 0;
  while (true) {
    const auto end = text.find('.', start);
    const std::string part = text.substr(start, end - start);
    if (!is_digits(part) || part.size() > 3 || (parts == 0 && part.front() == '0')) return false;
    ++parts;
    if (end == std::string::npos) return parts == 3;
    start = end + 1;
  }
}

// Return the slices of a request. Refuse one that the consumer does not serve itself.
std::set<std::string> slices_of(const NfProfile& consumer,
                                const std::optional<std::string>& slice) {
  if (!slice) return consumer.slices;
  if (!consumer.slices.contains(*slice)) throw Refused("slice_not_allowed");
  return {*slice};
}

std::set<std::string> common(const std::set<std::string>& one,
                             const std::set<std::string>& other) {
  std::set<std::string> result;
  std::set_intersection(one.begin(), one.end(), other.begin(), other.end(),
                        std::inserter(result, result.end()));
  return result;
}

// Write a file or directory to the disk itself. Without this, a power failure could undo it.
void flush(const std::string& path, int flags) {
  const int file = open(path.c_str(), flags | O_CLOEXEC);
  const bool done = file >= 0 && fsync(file) == 0;
  if (file >= 0) close(file);
  if (!done) throw std::runtime_error("cannot save the isolations");
}

}  // namespace

std::set<std::string> IsolationFile::load() const {
  struct stat info {};
  if (stat(path_.c_str(), &info) != 0) {
    if (errno != ENOENT) throw std::runtime_error("cannot read the isolations");
    save({});  // Fails now if the place cannot be written, and not in an emergency
    return {};
  }
  const std::string text = read_file(path_);
  if (!text.empty() && text.back() != '\n')
    throw std::runtime_error("the file with the isolations is damaged");
  std::set<std::string> result;
  std::istringstream lines(text);
  for (std::string line; std::getline(lines, line);)
    if (!is_uuid4(line) || !result.insert(line).second)
      throw std::runtime_error("the file with the isolations is damaged");
  return result;
}

void IsolationFile::save(const std::set<std::string>& isolated) const {
  std::string text;
  for (const auto& id : isolated) text += id + "\n";
  const std::string temporary = path_ + ".tmp";
  const int file = open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  const bool written =
      file >= 0 && write(file, text.data(), text.size()) == static_cast<ssize_t>(text.size()) &&
      fsync(file) == 0;
  if (file >= 0) close(file);
  if (!written || rename(temporary.c_str(), path_.c_str()) != 0)
    throw std::runtime_error("cannot save the isolations");
  const std::string folder = std::filesystem::path(path_).parent_path();
  flush(folder.empty() ? "." : folder, O_RDONLY);
}

NrfCheck::NrfCheck(NrfPolicy policy, const ProofVerifier& proofs)
    : policy_(std::move(policy)), callers_("NRF", policy_.proxies, proofs) {
  if (policy_.token_lifetime_s < 1 || policy_.maximum_automatic < 0)
    throw std::runtime_error("the lifetime of a token must be positive, and the limit of "
                             "automatic isolations not negative");
  if (!is_p256(policy_.key.get()) || policy_.kid.empty())
    throw std::runtime_error("an NRF needs a P-256 key and its name");
  for (const auto& profile : policy_.profiles) {
    if (profile.slices.empty()) throw std::runtime_error("a profile needs a slice");
    for (const auto& slice : profile.slices) slice_claim(slice);
    for (const auto& [service, types] : profile.services)
      if (!is_service(service))
        throw std::runtime_error("a service name has only letters, digits, and _:-");
    if (const auto& address = profile.address) {
      if (!is_host(address->host) || address->port < 1 || address->port > 65'535)
        throw std::runtime_error("an address needs a name such as udm.example, and a port");
      for (const auto& [service, version] : address->versions)
        if (!profile.services.contains(service) || !is_version(version))
          throw std::runtime_error("a version belongs to a service, and looks like 1.0.0");
    }
    if (profile.identity.type.empty() || profile.identity.plmn != policy_.self.plmn)
      throw std::runtime_error("a profile needs a type and the network of the NRF");
    if (!profiles_.emplace(profile.identity.id, profile).second)
      throw std::runtime_error("each function needs its own instance id");
  }
  if (!policy_.isolations.empty()) isolated_ = IsolationFile(policy_.isolations).load();
}

const NfProfile& NrfCheck::known(const Identity& caller) const {
  const auto found = profiles_.find(caller.id);
  if (found == profiles_.end() || found->second.identity != caller)
    throw Refused("function_not_enrolled");
  if (isolated_.contains(caller.id)) throw Refused("function_isolated");
  return found->second;
}

bool NrfCheck::arrive(const std::string& id) {
  const bool is_new = available_.insert(id).second;
  if (is_new && listener_) listener_(id, false);
  return is_new;
}

// Return the profile of the consumer. A proxy must be enrolled too.
const NfProfile& NrfCheck::consumer(const Identity& caller,
                                    const std::optional<std::string>& proof,
                                    const std::optional<std::string>& claimed_type,
                                    const std::optional<std::string>& claimed_plmn,
                                    double now) {
  known(caller);
  const NfProfile& found = known(callers_.consumer(caller, proof, now));
  if ((claimed_type && *claimed_type != found.identity.type) ||
      (claimed_plmn && *claimed_plmn != found.identity.plmn))
    throw Refused("claims_do_not_match_certificate");
  if (!available_.contains(found.identity.id)) throw Refused("function_not_registered");
  return found;
}

std::vector<std::string> NrfCheck::producers(const Identity& consumer,
                                             const std::string& nf_type,
                                             const std::string& scope,
                                             const std::set<std::string>& slices) const {
  std::vector<std::string> result;
  const auto wanted = words(scope);
  for (const auto& id : available_) {
    const NfProfile& profile = profiles_.at(id);
    if (profile.identity.type != nf_type || common(slices, profile.slices).empty()) continue;
    if (std::all_of(wanted.begin(), wanted.end(), [&](const std::string& service) {
          const auto offered = profile.services.find(service);
          return offered != profile.services.end() && offered->second.contains(consumer.type);
        }))
      result.push_back(id);
  }
  // One answer for "none exists" and "not allowed", so that asking reveals nothing
  if (result.empty()) throw Refused("no_authorized_producer");
  return result;
}

std::vector<std::string> NrfCheck::discover(const Identity& caller, const std::string& nf_type,
                                            const std::string& service,
                                            const std::optional<std::string>& slice,
                                            const std::optional<std::string>& proof,
                                            const std::string& claimed_type, double now) {
  const NfProfile& who = consumer(caller, proof, claimed_type, {}, time_.at(now));
  return producers(who.identity, nf_type, service, slices_of(who, slice));
}

std::string NrfCheck::token(const Identity& caller, const TokenRequest& request, double now) {
  now = time_.at(now);
  const NfProfile& who =
      consumer(caller, request.proof, request.claimed_type, request.claimed_plmn, now);
  const auto slices = slices_of(who, request.slice);
  if (request.plmn && *request.plmn != policy_.self.plmn) throw Refused("no_roaming_partner");
  if (request.nf_type == "NRF") {
    // For the NRF's own services. It decides by the certificate alone, so such a token gives
    // its holder nothing here, but some cores ask for one before they search
    const auto wanted = words(request.scope);
    if ((request.target && *request.target != policy_.self.id) ||
        !std::all_of(wanted.begin(), wanted.end(), [](const std::string& service) {
          return service == "nnrf-nfm" || service == "nnrf-disc";
        }))
      throw Refused("no_authorized_producer");
    return sign(who.identity, Json::array({policy_.self.id}), request.scope, now, {});
  }
  const auto found = producers(who.identity, request.nf_type, request.scope, slices);
  if (request.target && std::find(found.begin(), found.end(), *request.target) == found.end())
    throw Refused("no_authorized_producer");
  std::set<std::string> shared;
  for (const auto& id : request.target ? std::vector{*request.target} : found)
    shared.merge(common(slices, profiles_.at(id).slices));
  Json list = Json::array();
  for (const auto& slice : shared) list.push_back(slice_claim(slice));
  return sign(who.identity, request.target ? Json::array({*request.target}) : Json(request.nf_type),
              request.scope, now, list);
}

// Sign the claims that every token has, and the slices if there are any.
std::string NrfCheck::sign(const Identity& consumer, const Json& audience,
                           const std::string& scope, double now, const Json& slices) const {
  const auto issued = static_cast<long long>(now);
  Json claims = {
      {"iss", policy_.self.id},
      {"sub", consumer.id},
      {"aud", audience},
      {"scope", scope},
      {"iat", issued},
      {"exp", issued + policy_.token_lifetime_s},
      {"consumerPlmnId", plmn_claim(consumer.plmn)},
      {"producerPlmnId", plmn_claim(policy_.self.plmn)}};
  if (!slices.is_null()) claims["producerSnssaiList"] = slices;
  return sign_token(claims, policy_.key.get(), policy_.kid);
}

bool NrfCheck::isolate(const std::string& id, bool keep_last) {
  const auto found = profiles_.find(id);
  if (found == profiles_.end()) throw BadInput("unknown network function");
  if (isolated_.contains(id)) {
    remember();  // Saving it may have failed the first time
    return true;
  }
  if (keep_last && isolated_.size() >= static_cast<std::size_t>(policy_.maximum_automatic))
    return false;
  // A function that is not available leaves no gap when it is isolated
  if (keep_last && available_.contains(id) &&
      std::none_of(available_.begin(), available_.end(), [&](const std::string& other) {
        return other != id &&
               profiles_.at(other).identity.type == found->second.identity.type;
      }))
    return false;
  // First here, so that no new token is issued, then in the file, then to others
  isolated_.insert(id);
  available_.erase(id);
  std::exception_ptr failure;
  try {
    remember();
  } catch (const std::runtime_error&) {
    failure = std::current_exception();  // Others must still hear of it
  }
  if (listener_) listener_(id, true);
  if (failure) std::rethrow_exception(failure);
  return true;
}

void NrfCheck::release(const std::string& id) {
  if (!profiles_.contains(id) && !isolated_.contains(id))
    throw BadInput("unknown network function");
  // First in the file: if that fails, the function stays isolated
  std::set<std::string> left = isolated_;
  left.erase(id);
  if (!policy_.isolations.empty()) IsolationFile(policy_.isolations).save(left);
  isolated_ = std::move(left);
  if (listener_) listener_(id, false);
}

std::optional<std::string> NrfCheck::nf_type(const std::string& id) const {
  const auto found = profiles_.find(id);
  return found == profiles_.end() ? std::nullopt : std::optional(found->second.identity.type);
}

std::optional<NfAddress> NrfCheck::address(const std::string& id) const {
  const auto found = profiles_.find(id);
  return found == profiles_.end() ? std::nullopt : found->second.address;
}

void NrfCheck::remember() const {
  if (!policy_.isolations.empty()) IsolationFile(policy_.isolations).save(isolated_);
}

}  // namespace sba
