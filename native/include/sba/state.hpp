// Author: Rajib Dash
// Description: What must survive a restart: isolated functions, and a journal of changes.
#pragma once

#include <set>
#include <string>
#include <vector>

#include "sba/text.hpp"

namespace sba {

// Replace a file in one step, so that a crash leaves either the old text or the new one. The
// text is on the disk itself when this returns.
void replace_file(const std::string& path, const std::string& text);

// The isolated functions, one id in each line.
class IsolationFile {
 public:
  explicit IsolationFile(std::string path) : path_(std::move(path)) {}

  // Return what is stored. A damaged file must stop the program, or a function would be back.
  std::set<std::string> load() const;
  void save(const std::set<std::string>& isolated) const;

 private:
  std::string path_;
};

// The isolated functions that a producer or a proxy knows of. With an empty path, they are
// forgotten at the end. It has no lock of its own.
class Isolations {
 public:
  explicit Isolations(std::string path);

  // Take the newest state of a function. An isolation counts at once, also if it cannot be
  // saved; a release counts only when it is saved. Throws if saving fails.
  void changed(const std::string& id, bool isolated);

  bool contains(const std::string& id) const { return ids_.contains(id); }
  const std::set<std::string>& ids() const { return ids_; }

 private:
  void save(const std::set<std::string>& ids);

  std::string path_;
  std::set<std::string> ids_;
  bool unsaved_ = false;
};

// Changes as lines of JSON, in the order in which they happened. Each line holds one change,
// so saving costs the same however much is stored. Now and then the owner writes everything
// again. The lines survive a crash of the program, but the last ones not a power failure.
class Journal {
 public:
  explicit Journal(std::string path) : path_(std::move(path)) {}
  ~Journal();
  Journal(const Journal&) = delete;
  Journal& operator=(const Journal&) = delete;

  bool enabled() const { return !path_.empty(); }

  // Return all changes. Half a line at the end was never confirmed to anybody, so it is left
  // out. Any other damage stops the program.
  std::vector<Json> load() const;

  // Add changes that belong together. Throws if they cannot be saved, or not completely.
  void add(const std::vector<Json>& changes);

  // Replace everything.
  void rewrite(const std::vector<Json>& changes);

  // Return whether it is time to write everything again.
  bool full() const { return lines_ > limit_ || broken_; }

 private:
  void open_file();

  std::string path_;
  int file_ = -1;
  long long size_ = 0;
  std::size_t lines_ = 0, limit_ = 0;
  bool broken_ = false;  // The file lacks a change
};

}  // namespace sba
