// Author: Rajib Dash
// Description: Send requests to a server and measure the time until each answer.
#include <algorithm>
#include <iostream>
#include <vector>

#include "sba/http2.hpp"

namespace {

using namespace sba;

int run(const std::string& path) {
  const Json value = parse_json(read_file(path));
  const Json& tls = value.at("tls");
  const TlsFiles files{tls.at("certificate"), tls.at("key"), tls.at("authority"), ""};
  const std::string host = value.at("host"), id = value.at("id");
  const int port = value.at("port");
  const Request request{value.value("method", "GET"), value.at("path"),
                        value.at("headers").get<Fields>(), value.value("body", "")};
  const std::size_t warm_up = 20, count = value.at("count").get<std::size_t>() + warm_up;
  const auto at_once = value.at("at_once").get<std::size_t>();

  ProofVerifier proofs(files.authority, "");
  Census census({});
  Loop loop(files, {}, proofs, census);
  std::vector<double> times;
  std::map<std::string, int> statuses;
  std::size_t sent = 0, done = 0;
  Clock::time_point start;
  // Each answer makes room for the next request
  const std::function<void()> next = [&] {
    if (sent == count) return;
    ++sent;
    const auto begin = Clock::now();
    loop.send(host, port, id, request, [&, begin](std::optional<Response> response) {
      if (++done == warm_up) start = Clock::now();
      if (done > warm_up) {
        times.push_back(std::chrono::duration<double, std::micro>(Clock::now() - begin).count());
        ++statuses[response ? std::to_string(response->status) : "none"];
      }
      next();
    });
  };
  for (std::size_t i = 0; i < at_once; ++i) next();
  loop.run([&] { return done == count; });
  const double seconds = std::chrono::duration<double>(Clock::now() - start).count();
  std::sort(times.begin(), times.end());
  const auto cut = [&times](std::size_t percent) { return times[times.size() * percent / 100]; };
  std::cout << Json{{"median_us", cut(50)}, {"p95_us", cut(95)}, {"p99_us", cut(99)},
                    {"per_second", static_cast<double>(times.size()) / seconds},
                    {"statuses", statuses}} << "\n";
  return 0;
}

}  // namespace

int main(int count, char** arguments) {
  try {
    if (count != 2) throw std::runtime_error("usage: sba-bench settings.json");
    return run(arguments[1]);
  } catch (const std::exception& error) {
    std::cerr << "sba-bench: " << error.what() << "\n";
    return 1;
  }
}
