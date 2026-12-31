// Author: Rajib Dash
// Description: What must survive a restart: isolated functions, and a journal of changes.
#include "sba/state.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <filesystem>
#include <sstream>

#include "sba/crypto.hpp"

namespace sba {
namespace {

constexpr std::size_t kSpareLines = 1'000;

std::string as_lines(const std::vector<Json>& changes) {
  std::string text;
  for (const auto& change : changes) text += change.dump() + "\n";
  return text;
}

bool write_all(int file, const std::string& text) {
  std::size_t done = 0;
  while (done < text.size()) {
    const auto count = write(file, text.data() + done, text.size() - done);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) return false;
    done += static_cast<std::size_t>(count);
  }
  return true;
}

}  // namespace

void replace_file(const std::string& path, const std::string& text) {
  const std::string temporary = path + ".tmp";
  const int file = open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  const bool written = file >= 0 && write_all(file, text) && fsync(file) == 0;
  if (file >= 0) close(file);
  if (!written || rename(temporary.c_str(), path.c_str()) != 0)
    throw std::runtime_error("cannot save " + path);
  // Without this, a power failure could undo the new name
  const std::string parent = std::filesystem::path(path).parent_path();
  const int folder = open(parent.empty() ? "." : parent.c_str(), O_RDONLY | O_CLOEXEC);
  const bool flushed = folder >= 0 && fsync(folder) == 0;
  if (folder >= 0) close(folder);
  if (!flushed) throw std::runtime_error("cannot save " + path);
}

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
  replace_file(path_, text);
}

Isolations::Isolations(std::string path) : path_(std::move(path)) {
  if (!path_.empty()) ids_ = IsolationFile(path_).load();
}

void Isolations::changed(const std::string& id, bool isolated) {
  if (ids_.contains(id) == isolated && !unsaved_) return;
  if (isolated) {
    ids_.insert(id);
    return save(ids_);
  }
  std::set<std::string> left = ids_;
  left.erase(id);
  save(left);
  ids_ = std::move(left);
}

void Isolations::save(const std::set<std::string>& ids) {
  if (path_.empty()) return;
  unsaved_ = true;
  IsolationFile(path_).save(ids);
  unsaved_ = false;
}

Journal::~Journal() {
  if (file_ >= 0) close(file_);
}

std::vector<Json> Journal::load() const {
  struct stat info {};
  if (!enabled() || (stat(path_.c_str(), &info) != 0 && errno == ENOENT)) return {};
  std::vector<Json> changes;
  std::istringstream lines(read_file(path_));
  for (std::string line; std::getline(lines, line);) {
    if (lines.eof()) break;  // It has no end
    try {
      changes.push_back(parse_json(line));
    } catch (const BadInput&) {
      throw std::runtime_error(path_ + " is damaged in line " +
                               std::to_string(changes.size() + 1));
    }
  }
  return changes;
}

void Journal::open_file() {
  if (file_ >= 0) close(file_);
  file_ = open(path_.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC);
  struct stat info {};
  if (file_ < 0 || fstat(file_, &info) != 0) throw std::runtime_error("cannot open " + path_);
  size_ = static_cast<long long>(info.st_size);
}

void Journal::add(const std::vector<Json>& changes) {
  if (!enabled() || changes.empty()) return;
  const std::string text = as_lines(changes);
  if (broken_ || file_ < 0 || !write_all(file_, text)) {
    broken_ = true;
    // A full disk can leave half a line in front of the next one
    if (file_ >= 0 && ftruncate(file_, static_cast<off_t>(size_)) != 0)
      std::fputs("cannot repair a file\n", stderr);
    throw std::runtime_error("cannot save a change in " + path_);
  }
  size_ += static_cast<long long>(text.size());
  lines_ += changes.size();
}

void Journal::rewrite(const std::vector<Json>& changes) {
  if (!enabled()) return;
  broken_ = true;
  replace_file(path_, as_lines(changes));
  open_file();
  broken_ = false;
  lines_ = changes.size();
  limit_ = 2 * lines_ + kSpareLines;
}

}  // namespace sba
