// Author: Rajib Dash
// Description: Tamper-evident audit log in the same format as audit.py.
#include "sba/audit.hpp"

#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <ctime>
#include <sstream>

#include "sba/crypto.hpp"

namespace sba {
namespace {

constexpr const char* kPolicyVersion = "sba-lab-v1";

std::string mac(const std::string& key, const std::string& previous, const std::string& body) {
  const std::string text = previous + body;
  unsigned char value[EVP_MAX_MD_SIZE];
  unsigned length = 0;
  if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
            reinterpret_cast<const unsigned char*>(text.data()), text.size(), value, &length))
    throw std::runtime_error("cannot compute the hash of an audit record");
  std::string result;
  for (unsigned i = 0; i < length; ++i) {
    char part[3];
    std::snprintf(part, sizeof part, "%02x", value[i]);
    result += part;
  }
  return result;
}

std::string now_as_text() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const auto us = std::chrono::duration_cast<std::chrono::microseconds>(now).count();
  const auto seconds = static_cast<std::time_t>(us / 1'000'000);
  std::tm parts{};
  gmtime_r(&seconds, &parts);
  char date[32], result[48];
  std::strftime(date, sizeof date, "%Y-%m-%dT%H:%M:%S", &parts);
  std::snprintf(result, sizeof result, "%s.%06d+00:00", date, static_cast<int>(us % 1'000'000));
  return result;
}

}  // namespace

AuditLog::AuditLog(std::string path, std::string key)
    : path_(std::move(path)), key_(std::move(key)) {
  if (key_.size() < 16) throw std::runtime_error("the audit key must contain at least 16 bytes");
  file_ = open(path_.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
  if (file_ < 0) throw std::runtime_error("cannot open the audit log");
  try {
    verify();
  } catch (...) {
    close(file_);
    throw;
  }
}

AuditLog::~AuditLog() { close(file_); }

void AuditLog::verify() {
  const std::string text = read_file(path_);
  if (!text.empty() && text.back() != '\n') throw std::runtime_error("the audit log is damaged");
  std::istringstream lines(text);
  for (std::string line; std::getline(lines, line);) {
    try {
      Json record = parse_json(line);
      const auto found = record.at("mac").get<std::string>();
      record.erase("mac");
      if (count_ == 0 && record.at("event") == "log_continued") {
        count_ = record.at("sequence").get<long long>() - 1;
        head_ = record.at("reason").get<std::string>();
      }
      // Names in order, no spaces, and only ASCII: the same text as in Python
      const std::string body = record.dump(-1, ' ', true);
      const std::string expected = mac(key_, head_, body);
      if (record.at("sequence") != count_ + 1 || found.size() != expected.size() ||
          CRYPTO_memcmp(found.data(), expected.data(), expected.size()) != 0)
        throw BadInput("changed");
      ++count_;
      head_ = found;
    } catch (const std::exception&) {
      throw std::runtime_error("the audit log fails verification at record " +
                               std::to_string(count_ + 1));
    }
  }
  size_ = static_cast<long long>(text.size());
}

void AuditLog::append(const std::string& event, const std::string& subject,
                      const std::string& target, bool allowed, const std::string& reason) {
  write(event, subject, target, allowed ? "allow" : "deny", reason, kPolicyVersion);
}

void AuditLog::write(const std::string& event, const std::string& subject,
                     const std::string& target, const std::string& outcome,
                     const std::string& reason, const std::string& version) {
  const std::lock_guard lock(mutex_);
  struct stat by_name {}, opened {};
  if (stat(path_.c_str(), &by_name) != 0 || fstat(file_, &opened) != 0 ||
      by_name.st_ino != opened.st_ino || by_name.st_dev != opened.st_dev ||
      opened.st_size != size_)
    throw std::runtime_error("the audit log was changed by something else");
  Json record = {{"event", event},
                 {"outcome", outcome},
                 {"policy_version", version},
                 {"reason", reason},
                 {"recorded_at", now_as_text()},
                 {"sequence", count_ + 1},
                 {"subject", subject},
                 {"target", target}};
  const std::string head = mac(key_, head_, record.dump(-1, ' ', true));
  record["mac"] = head;
  const std::string line = record.dump(-1, ' ', true) + "\n";
  if (::write(file_, line.data(), line.size()) != static_cast<ssize_t>(line.size())) {
    // A full disk can leave half a record, which would make the log unusable
    if (ftruncate(file_, static_cast<off_t>(size_)) != 0)
      std::fputs("cannot repair the audit log\n", stderr);
    throw std::runtime_error("cannot write the audit log");
  }
  size_ += static_cast<long long>(line.size());
  ++count_;
  head_ = head;
}

}  // namespace sba
