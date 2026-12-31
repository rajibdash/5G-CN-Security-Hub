// Author: Rajib Dash
// Description: Tamper-evident audit log in the same format as audit_log.py.
#pragma once

#include <mutex>
#include <string>

namespace sba {

// Append-only log of one program. Several of its threads may write. Each record's keyed hash
// covers the one before it.
class AuditLog {
 public:
  // Verify an existing file first, and refuse to continue a damaged one.
  AuditLog(std::string path, std::string key);
  ~AuditLog();
  AuditLog(const AuditLog&) = delete;
  AuditLog& operator=(const AuditLog&) = delete;

  // Write one decision, or throw. Without a record there must be no access.
  void append(const std::string& event, const std::string& subject, const std::string& target,
              bool allowed, const std::string& reason);

  // The same for a decision with other outcomes, or under another policy.
  void write(const std::string& event, const std::string& subject, const std::string& target,
             const std::string& outcome, const std::string& reason, const std::string& version);

 private:
  void verify();

  std::mutex mutex_;  // For everything below, except in the constructor
  std::string path_;
  std::string key_;
  std::string head_ = std::string(64, '0');
  long long count_ = 0;
  long long size_ = 0;
  int file_ = -1;
};

}  // namespace sba
