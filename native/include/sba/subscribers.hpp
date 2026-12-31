// Author: Rajib Dash
// Description: Which network function may read the data of which subscriber, as a UDM decides.
#pragma once

#include <functional>
#include <list>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>

#include "sba/crypto.hpp"
#include "sba/state.hpp"

namespace sba {

struct SubscriberPolicy {
  int confirmation_s = 60;        // How long after an authentication an AMF can register
  int sessions_per_period = 100;  // New subscribers that one SMF may ask about
  int period_s = 60;
  int maximum = 100'000;  // Confirmations, and as many subscribers with an AMF
};

// What an AUSF reports about one authentication (AuthEvent in TS 29.503).
struct AuthEvent {
  std::string ausf_id;
  bool success;
  double time_s;
  std::string network;  // Such as 5G:mnc001.mcc001.3gppnetwork.org
};

struct Guami {
  std::string plmn;    // Such as 001-01
  std::string number;  // The AMF's number in that network
  bool operator==(const Guami&) const = default;
};

// Who claims to serve a subscriber (Amf3GppAccessRegistration in TS 29.503).
struct AmfRegistration {
  std::string amf_id;
  Guami guami;
  bool operator==(const AmfRegistration&) const = default;
};

// Return a network as authentication names it, always with three digits.
std::string network_name(const std::string& plmn);

// The same rules as SubscriberRegister in subscribers.py, with the same reasons.
//
// ``confirm``, ``register_amf``, and ``deregister`` only check, or throw Refused. They
// return the change, so that the caller can write its audit record in between.
//
// With a path, each change is in a file before it counts, and a restarted program goes on from
// there. It has no lock of its own: hold one from the check to the change.
class SubscriberRegister {
 public:
  explicit SubscriberRegister(SubscriberPolicy policy, std::string path = "");

  std::function<void()> confirm(const std::string& supi, const AuthEvent& event,
                                const Identity& consumer, double now);

  // The change returns whether the registration is new.
  std::function<bool()> register_amf(const std::string& supi, const std::string& access,
                                     const AmfRegistration& claimed, const Identity& consumer,
                                     double now);

  std::function<void()> deregister(const std::string& supi, const std::string& access,
                                   const Guami& guami, const Identity& consumer);

  // Refuse a function that does not serve this subscriber, or does not need the data.
  void read(const std::string& supi, const std::string& data, const Identity& consumer,
            double now);

  // Take every subscriber from an isolated function. A release gives none back.
  void isolation_changed(const std::string& id, bool isolated);

 private:
  struct Confirmation {
    double time_s;
    std::string used_by = {};  // The only AMF that can use it, once there is one
    bool spent = false;
  };
  using Key = std::pair<std::string, std::string>;  // Subscriber and network
  // For one SMF, the subscribers of this period, with the oldest one first
  struct Asked {
    std::list<std::pair<std::string, double>> order;
    std::set<std::string> names;
  };

  Confirmation* usable(const std::string& supi, const Identity& consumer, double now);
  std::vector<Json> drop(const std::string& supi, const std::string& access);
  void load();
  void save(const std::vector<Json>& changes);
  std::vector<Json> everything() const;
  void count(const std::string& supi, const std::string& smf_id, double now);

  const SubscriberPolicy policy_;
  Journal journal_;
  std::map<Key, Confirmation> confirmed_;
  std::map<std::string, std::map<std::string, AmfRegistration>> serving_;
  std::map<std::string, Asked> asked_;
};

}  // namespace sba
