// Author: Rajib Dash
// Description: Reading the settings file of the program, strictly.
#pragma once

#include <set>
#include <stdexcept>
#include <string>

#include "sba/audit.hpp"
#include "sba/text.hpp"

namespace sba {

// Return an object's member, after refusing names that nothing reads. A misspelled
// setting would otherwise be ignored in silence.
class Settings {
 public:
  Settings(const Json& value, std::string where, std::set<std::string> known)
      : value_(value), where_(std::move(where)) {
    if (!value.is_object()) throw std::runtime_error(where_ + " must be an object");
    for (const auto& [name, unused] : value.items())
      if (!known.contains(name))
        throw std::runtime_error(where_ + " has an unknown setting: " + name);
  }

  template <class T>
  T get(const char* name) const {
    try {
      return value_.at(name).get<T>();
    } catch (const Json::exception&) {
      throw std::runtime_error(where_ + " needs a valid value for " + name);
    }
  }

  template <class T>
  T get(const char* name, T fallback) const {
    return value_.contains(name) ? get<T>(name) : fallback;
  }

  // Return a whole number. The JSON library would cut 1.5 to 1, and read true as 1.
  int whole(const char* name) const {
    const Json value = get<Json>(name);
    if (!value.is_number_integer() || value > Json(1'000'000'000) || value < Json(-1'000'000'000))
      throw std::runtime_error(where_ + " needs a whole number for " + name);
    return value.get<int>();
  }
  int whole(const char* name, int fallback) const {
    return value_.contains(name) ? whole(name) : fallback;
  }

  // Return a number. The JSON library would read true as 1.
  double number(const char* name, double fallback) const {
    if (!value_.contains(name)) return fallback;
    if (!value_.at(name).is_number())
      throw std::runtime_error(where_ + " needs a number for " + name);
    return value_.at(name).get<double>();
  }

  // An empty object stands for a missing one.
  Json object(const char* name) const { return get<Json>(name, Json::object()); }

 private:
  Json value_;
  std::string where_;
};

// Return a text that is an instance id. An empty or wrong one could never match.
inline std::string checked_id(const std::string& id) {
  if (!is_uuid4(id)) throw std::runtime_error("an instance id must be a UUID of version 4");
  return id;
}

inline AuditLog open_log(const Settings& settings) {
  const Json value = settings.get<Json>("audit");
  const Settings audit(value, "audit", {"path", "key"});
  return AuditLog(audit.get<std::string>("path"), read_file(audit.get<std::string>("key")));
}

}  // namespace sba
