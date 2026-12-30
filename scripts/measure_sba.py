#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Measure what checks between network functions cost and stop (clearance extra and h2).

Requests travel over real HTTP/2 connections with TLS 1.3 on this computer. The network
functions, the traffic, and the attacks are synthetic. ``pip install h2`` is needed.
"""

from __future__ import annotations

import argparse
import platform
import random
import socket
import ssl
import statistics
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

import h2.config
import h2.connection
import h2.events
import h2.exceptions

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from security_hub.clearance.certificates import LabCertificateAuthority, new_key  # noqa: E402
from security_hub.hub import (  # noqa: E402
    AuditLog,
    CallerCheck,
    LabNrf,
    LabProducer,
    LabScp,
    NfIdentity,
    NfProfile,
    NfTrustController,
    NfTrustPolicy,
    SbaError,
    SignalingBaseline,
    SignalingWatch,
)
from security_hub.hub.sba import sign_assertion  # noqa: E402
from security_hub.hub.service import _identity  # noqa: E402
from security_hub.keys import PrivateKey  # noqa: E402

HOME, SDM, UECM, SLICE = "001-01", "nudm-sdm", "nudm-uecm", "ps"
AMF, SMF, UDM, SCP, NRF = (
    NfIdentity(f"{kind.lower()}-1", kind, HOME) for kind in ("AMF", "SMF", "UDM", "SCP", "NRF")
)
ANSWER = b'{"subscribedUeAmbr":{"uplink":"1 Gbps","downlink":"2 Gbps"}}'
ROUNDS, REQUESTS = 10, 200
Headers = dict[str, str]


class NoAudit(AuditLog):
    """Keeps nothing, to show the cost of the checks without the log."""

    def __init__(self) -> None:
        """Open no file."""

    def append(self, **fields: str) -> dict[str, object]:
        """Drop the record."""
        return dict(fields)


# --- HTTP/2, one request at a time per connection ------------------------------------


class Client:
    """One HTTP/2 connection. It sends a request and waits for the answer."""

    def __init__(self, port: int, tls: ssl.SSLContext | None) -> None:
        link = socket.create_connection(("127.0.0.1", port), timeout=5)
        link.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._link = tls.wrap_socket(link, server_hostname="localhost") if tls else link
        self._state = h2.connection.H2Connection(h2.config.H2Configuration(header_encoding="utf-8"))
        self._state.initiate_connection()
        self._link.sendall(self._state.data_to_send())

    def get(self, service: str, headers: Mapping[str, str]) -> tuple[int, str]:
        """Send a GET request and return the status and the body."""
        stream = self._state.get_next_available_stream_id()
        self._state.send_headers(stream, [
            (":method", "GET"), (":scheme", "https"), (":authority", "localhost"),
            (":path", f"/{service}/v2/imsi-001010000000001/am-data"), *headers.items(),
        ], end_stream=True)
        self._link.sendall(self._state.data_to_send())
        status, body = 0, b""
        while data := self._link.recv(65_536):
            for event in self._state.receive_data(data):
                if isinstance(event, h2.events.ResponseReceived):
                    status = next(int(value) for name, value in event.headers or [] if name == ":status")
                elif isinstance(event, h2.events.DataReceived):
                    body += event.data or b""
                    self._state.acknowledge_received_data(
                        event.flow_controlled_length or 0, event.stream_id or stream
                    )
                elif isinstance(event, h2.events.StreamEnded):
                    return status, body.decode()
            self._link.sendall(self._state.data_to_send())
        raise OSError("the server closed the connection")

    def close(self) -> None:
        """End the connection."""
        self._link.close()


class Server:
    """Answers HTTP/2 requests. ``decide`` raises SbaError to refuse one."""

    def __init__(
        self, tls: ssl.SSLContext | None, decide: Callable[[NfIdentity | None, str, Headers], None]
    ) -> None:
        self._tls, self._decide = tls, decide
        self._socket = socket.create_server(("127.0.0.1", 0))
        self.port: int = self._socket.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        """Serve each connection in its own thread."""
        while True:
            link, _ = self._socket.accept()
            threading.Thread(target=self._serve, args=(link,), daemon=True).start()

    def _serve(self, link: socket.socket) -> None:
        """Answer the requests of one connection."""
        try:
            link.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            caller = None
            if self._tls:
                secure = self._tls.wrap_socket(link, server_side=True)
                name, kind = _identity(secure.getpeercert())
                link, caller = secure, NfIdentity(name, kind, HOME)
            state = h2.connection.H2Connection(
                h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
            )
            state.initiate_connection()
            link.sendall(state.data_to_send())
            while data := link.recv(65_536):
                for event in state.receive_data(data):
                    if isinstance(event, h2.events.RequestReceived):
                        self._answer(state, event, caller)
                link.sendall(state.data_to_send())
        except (OSError, h2.exceptions.ProtocolError):
            pass  # The client went away, or TLS refused it
        finally:
            link.close()

    def _answer(
        self, state: h2.connection.H2Connection, event: h2.events.RequestReceived,
        caller: NfIdentity | None,
    ) -> None:
        """Decide one request."""
        headers = {str(key): str(value) for key, value in event.headers or []}
        try:
            self._decide(caller, headers[":path"].split("/")[1], headers)
            status, body = "200", ANSWER
        except SbaError as error:
            status, body = "403", str(error).encode()
        assert event.stream_id is not None
        state.send_headers(event.stream_id, [(":status", status)])
        state.send_data(event.stream_id, body, end_stream=True)


# --- The levels that are compared -----------------------------------------------------


class Lab:
    """Certificates, tokens, and one server for each level of protection."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder
        self.authority = LabCertificateAuthority()
        (folder / "ca.pem").write_bytes(self.authority.certificate_pem)
        self.nrf_key, self.amf_key, self.smf_key = (PrivateKey() for _ in range(3))
        slices = frozenset({SLICE})
        strict = NfProfile(
            UDM, slices, {SDM: frozenset({"AMF", "SMF"}), UECM: frozenset({"AMF"})}
        )
        # 3GPP does not ask the producer to check the consumer's type again
        loose = NfProfile(UDM, slices, dict.fromkeys((SDM, UECM), frozenset({"AMF", "SMF"})))
        profiles = [NfProfile(who, slices) for who in (AMF, SMF, SCP)]
        self.audit = AuditLog(folder / "audit.jsonl", b"k" * 32)
        self.nrf = LabNrf(NRF, self.nrf_key, self.audit, [*profiles, strict])
        self.wrong_nrf = LabNrf(NRF, self.nrf_key, self.audit, [*profiles, loose])
        for nrf in (self.nrf, self.wrong_nrf):
            for who in (AMF, SMF, UDM, SCP):
                nrf.register(who)
        callers = CallerCheck("UDM", proxies={"scp-1"}, certificates={
            "amf-1": (AMF, self.amf_key.public), "smf-1": (SMF, self.smf_key.public),
        })
        token_only = LabProducer(loose, "nrf-1", self.nrf_key.public, NoAudit())
        full = LabProducer(strict, "nrf-1", self.nrf_key.public, self.audit, callers=callers)
        self.nrf.subscribe(full.isolation_changed)
        tls = self.server_context(UDM)
        self.producer = Server(tls, self._check(full))
        self.scp = LabScp(
            SCP, SignalingWatch({
                "AMF": SignalingBaseline.learn([10_000] * 20, [0] * 20, {("UDM", SDM)}),
            }),
            NfTrustController(self.nrf, self.audit, NfTrustPolicy()).report,
        )
        self._onward = threading.local()
        self.levels: dict[str, tuple[Server, bool]] = {
            "HTTP/2 without TLS or checks": (Server(None, lambda *_: None), False),
            "Mutual TLS only": (Server(tls, lambda *_: None), True),
            "Mutual TLS and token": (Server(tls, self._check(token_only)), True),
            "All checks and audit log": (self.producer, True),
            "All checks, through the watching proxy": (
                Server(self.server_context(SCP), self._forward), True
            ),
        }

    def _check(self, producer: LabProducer) -> Callable[[NfIdentity | None, str, Headers], None]:
        """Return a decision that a producer makes from the headers."""
        def decide(caller: NfIdentity | None, service: str, headers: Headers) -> None:
            assert caller is not None
            producer.handle(
                caller, headers.get("authorization", "").removeprefix("Bearer "), service, SLICE,
                assertion=headers.get("3gpp-sbi-client-credentials"),
            )
        return decide

    def _forward(self, caller: NfIdentity | None, service: str, headers: Headers) -> None:
        """Act as the proxy: count the request and send it on over a second connection."""
        assert caller is not None
        if not hasattr(self._onward, "client"):
            self._onward.client = Client(self.producer.port, self.client_context(SCP))
        kept = {k: v for k, v in headers.items() if not k.startswith(":")}

        def send() -> str:
            status, body = self._onward.client.get(service, kept)
            if status != 200:
                raise SbaError(body)
            return caller.instance_id

        self.scp.watch_request(
            caller, ("UDM", service), kept.get("3gpp-sbi-client-credentials"), send
        )

    def _files(
        self, who: NfIdentity, authority: LabCertificateAuthority, server: bool
    ) -> tuple[Path, Path]:
        """Write a certificate and its key, and return their paths."""
        key, public = new_key()
        stem = f"{who.instance_id}-{server}-{authority is self.authority}"
        paths = self._folder / f"{stem}.pem", self._folder / f"{stem}.key"
        paths[0].write_bytes(
            authority.issue(who.instance_id, who.nf_type, public, server=server)
        )
        paths[1].write_bytes(key)
        return paths

    def server_context(self, who: NfIdentity) -> ssl.SSLContext:
        """Return TLS 1.3 settings that require a client certificate."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(self._folder / "ca.pem")
        context.load_cert_chain(*self._files(who, self.authority, True))
        context.set_alpn_protocols(["h2"])
        return context

    def client_context(
        self, who: NfIdentity, authority: LabCertificateAuthority | None = None
    ) -> ssl.SSLContext:
        """Return TLS 1.3 settings with a client certificate."""
        context = ssl.create_default_context(cafile=str(self._folder / "ca.pem"))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(*self._files(who, authority or self.authority, False))
        context.set_alpn_protocols(["h2"])
        return context

    def headers(self, token: str, proxied: bool, signer: NfIdentity = AMF) -> Headers:
        """Return the headers of a request, with the signer's proof for a proxy."""
        result = {"authorization": f"Bearer {token}"}
        if proxied:
            result["3gpp-sbi-client-credentials"] = sign_assertion(
                self.amf_key if signer is AMF else self.smf_key, signer, {"UDM"}
            )
        return result


# --- Measurements ---------------------------------------------------------------------


def latency(lab: Lab) -> None:
    """Measure one request after another at each level, in turns."""
    times: dict[str, list[float]] = {name: [] for name in lab.levels}
    clients = {
        name: Client(server.port, lab.client_context(AMF) if tls else None)
        for name, (server, tls) in lab.levels.items()
    }
    for name, client in clients.items():  # Warm up, and check that good requests pass
        for _ in range(50):
            if client.get(SDM, lab.headers(token(lab), "proxy" in name))[0] != 200:
                raise SystemExit(f"{name}: a good request was refused")
    for number in range(ROUNDS):
        order = list(clients)
        random.Random(number).shuffle(order)
        for name in order:
            good, proxied = token(lab), "proxy" in name
            for _ in range(REQUESTS):
                start = time.perf_counter()  # The proof is made for each request
                status, _ = clients[name].get(SDM, lab.headers(good, proxied))
                times[name].append((time.perf_counter() - start) * 1e6)
                assert status == 200
    print("| Protection | Median | 95% | 99% | Added to the median |\n| --- | --- | --- | --- | --- |")
    base = statistics.median(next(iter(times.values())))
    for name, values in times.items():
        cuts = statistics.quantiles(values, n=100)
        print(
            f"| {name} | {cuts[49]:.0f} µs | {cuts[94]:.0f} µs | {cuts[98]:.0f} µs | "
            f"{cuts[49] - base:+.0f} µs |"
        )
    for client in clients.values():
        client.close()


def token(lab: Lab, who: NfIdentity = AMF, service: str = SDM) -> str:
    """Return a fresh token."""
    return lab.nrf.request_token(who, "UDM", service, SLICE)


def parts(lab: Lab) -> None:
    """Measure each check alone, without a network."""
    good = token(lab)
    proof = sign_assertion(lab.amf_key, AMF, {"UDM"}, lifetime_s=10)
    profile = NfProfile(UDM, frozenset({SLICE}), {SDM: frozenset({"AMF"})})
    certificates = {"amf-1": (AMF, lab.amf_key.public)}
    producer = LabProducer(
        profile, "nrf-1", lab.nrf_key.public, NoAudit(),
        callers=CallerCheck("UDM", proxies={"scp-1"}, certificates=certificates),
    )
    watch = SignalingWatch({"AMF": SignalingBaseline.learn([10] * 20, [0] * 20, ())})
    record = dict.fromkeys(
        ("event", "subject", "target", "outcome", "reason", "policy_version"), "lab"
    )
    print("\n| One step | Median |\n| --- | --- |")
    for name, step in {
        "Check a token (Ed25519) and its claims": lambda: producer.handle(AMF, good, SDM, SLICE),
        "The same, with the consumer's proof": lambda: producer.handle(
            SCP, good, SDM, SLICE, assertion=proof),
        "Create the consumer's proof": lambda: sign_assertion(lab.amf_key, AMF, {"UDM"}),
        "Write one audit record": lambda: lab.audit.append(**record),
        "Count one request in the proxy": lambda: watch.observe(AMF, ("UDM", SDM), False),
        "Issue a token, with its audit record": lambda: token(lab),
    }.items():
        values = []
        for _ in range(2_000):
            start = time.perf_counter()
            step()
            values.append((time.perf_counter() - start) * 1e6)
        print(f"| {name} | {statistics.median(values):.1f} µs |")


def attacks(lab: Lab) -> None:
    """Send each attack over the network at each level, and show which ones get through.

    An attack that is stopped for another reason than the expected one ends the program,
    so that no result looks right by accident.
    """
    issued, misissued = token(lab), lab.wrong_nrf.request_token(SMF, "UDM", UECM, SLICE)
    short = LabNrf(NRF, lab.nrf_key, NoAudit(), [
        NfProfile(AMF, frozenset({SLICE})),
        NfProfile(UDM, frozenset({SLICE}), {SDM: frozenset({"AMF"})}),
    ], token_lifetime_s=0.01)
    short.register(AMF)
    short.register(UDM)
    expired = short.request_token(AMF, "UDM", SDM, SLICE)
    forged = sign_forged(issued)
    time.sleep(0.05)
    stranger = LabCertificateAuthority("Another authority")
    cases = (  # Who sends it, whose proof goes to the proxy, and the reasons for a refusal
        ("Certificate from another authority", AMF, AMF, stranger, SDM, issued, ()),
        ("No token", AMF, AMF, None, SDM, "", ("token_not_authentic",)),
        ("Changed token", AMF, AMF, None, SDM, forged, ("token_not_authentic",)),
        ("Expired token", AMF, AMF, None, SDM, expired, ("token_expired",)),
        ("Stolen token, and stolen proof at the proxy", SMF, AMF, None, SDM, issued,
         ("token_of_another_function", "assertion_of_another_function")),
        ("Service that the token does not cover", AMF, AMF, None, UECM, issued,
         ("service_not_allowed",)),
        ("Token that the NRF issued by mistake", SMF, SMF, None, UECM, misissued,
         ("consumer_type_not_allowed",)),
        ("Isolated function with a valid token", AMF, AMF, None, SDM, issued,
         ("function_isolated",)),
    )
    print("\n| Attack | " + " | ".join(lab.levels) + " |\n| --- |" + " --- |" * len(lab.levels))
    stopped = dict.fromkeys(lab.levels, 0)
    for label, who, signer, authority, service, text, reasons in cases:
        if label.startswith("Isolated"):
            lab.nrf.isolate("amf-1", keep_last=False)
        row = []
        for name, (server, tls) in lab.levels.items():
            headers = lab.headers(text, "proxy" in name, signer)
            try:
                client = Client(server.port, lab.client_context(who, authority) if tls else None)
                status, reason = client.get(service, headers)
                client.close()
            except OSError as error:  # TLS refused the connection
                status, reason = 0, type(error).__name__
            passed = status == 200
            if not passed and (reason not in reasons if reasons else status != 0):
                raise SystemExit(f"{label}, {name}: stopped for another reason: {reason}")
            stopped[name] += not passed
            row.append("gets through" if passed else "stopped")
        print(f"| {label} | " + " | ".join(row) + " |")
    print("| **Stopped** | " + " | ".join(f"**{n} of {len(cases)}**" for n in stopped.values()) + " |")
    lab.nrf.release("amf-1")
    lab.nrf.register(AMF)


def sign_forged(good: str) -> str:
    """Return the token with one changed claim and the old signature."""
    body, seal = good.split(".")
    changed = bytes.fromhex(body).replace(SDM.encode(), b"nudm-all")
    return f"{changed.hex()}.{seal}"


# --- Detection, on synthetic traffic --------------------------------------------------


WINDOW_S, NORMAL_RATE, TRAINING, RUNS = 10.0, 20.0, 60, 100
NORMAL_WINDOWS, ATTACK_WINDOWS = 6, 6


@dataclass(frozen=True)
class Traffic:
    """What one function sends: requests per second, and refused ones among them."""

    rate: float
    refused_rate: float = 0.0
    new_service: bool = False


@dataclass
class Result:
    """What the Hub concluded over many runs."""

    actions: list[str] = field(default_factory=list)
    isolated_after: list[int] = field(default_factory=list)


def arrivals(random_source: random.Random, rate: float) -> int:
    """Return how many random (Poisson) arrivals fall into one window."""
    count, when = 0, random_source.expovariate(rate) if rate else WINDOW_S
    while when < WINDOW_S:
        count += 1
        when += random_source.expovariate(rate)
    return count


def windows(source: random.Random, traffic: Traffic, watch: SignalingWatch) -> None:
    """Send one window of traffic to the watch."""
    for _ in range(arrivals(source, traffic.rate)):
        watch.observe(AMF, ("UDM", SDM), False)
    for _ in range(arrivals(source, traffic.refused_rate)):
        watch.observe(AMF, ("UDM", SDM), True)
    if traffic.new_service:
        watch.observe(AMF, ("UDM", UECM), False)


def detection() -> None:
    """Judge harmless and harmful traffic that was not used for training."""
    cases = {
        "Normal traffic": Traffic(NORMAL_RATE),
        "Harmless: half more traffic than in training": Traffic(1.5 * NORMAL_RATE),
        "Harmless: all devices register again, 3 times the rate": Traffic(3 * NORMAL_RATE),
        "Harmless: a wrong setting, every request is refused": Traffic(0.0, NORMAL_RATE),
        "Burst, 1.25 times the rate": Traffic(1.25 * NORMAL_RATE),
        "Burst, 2 times the rate": Traffic(2 * NORMAL_RATE),
        "Burst, 5 times the rate": Traffic(5 * NORMAL_RATE),
        "Tries forbidden services, 1 per second": Traffic(NORMAL_RATE, 1.0),
        "Tries forbidden services, 1 in 10 seconds": Traffic(NORMAL_RATE, 0.1),
        "Uses an allowed service for the first time": Traffic(NORMAL_RATE, 0.0, True),
        "Steals data at the normal rate": Traffic(NORMAL_RATE),
    }
    print(
        f"\n{RUNS} runs for each row, {NORMAL_WINDOWS} normal windows and then "
        f"{ATTACK_WINDOWS} windows of the row's traffic, {WINDOW_S:.0f} s each, "
        f"{NORMAL_RATE:.0f} requests/s in training\n\n"
        "| Traffic | Windows sent to review | Runs that end in isolation | Median windows until then |\n"
        "| --- | --- | --- | --- |"
    )
    for row, (label, traffic) in enumerate(cases.items()):
        result = Result()
        for number in range(RUNS):
            source = random.Random(1_000 * row + number)
            judge(source, traffic, result)
        reviewed = sum(action != "keep" for action in result.actions)
        after = result.isolated_after
        print(
            f"| {label} | {reviewed} of {len(result.actions)} | {len(after)} of {RUNS} | "
            f"{statistics.median(after) if after else '-'} |"
        )


def judge(source: random.Random, traffic: Traffic, result: Result) -> None:
    """Train on fresh traffic, then run one case through the watch and the Hub."""
    baseline = SignalingBaseline.learn(
        [arrivals(source, NORMAL_RATE) for _ in range(TRAINING)], [0] * TRAINING,
        {("UDM", SDM)},
    )
    watch, slices = SignalingWatch({"AMF": baseline}), frozenset({SLICE})
    spare = NfIdentity("amf-2", "AMF", HOME)
    nrf = LabNrf(
        NRF, PrivateKey(), NoAudit(), [NfProfile(who, slices) for who in (AMF, spare)]
    )
    nrf.register(AMF)
    nrf.register(spare)
    hub = NfTrustController(nrf, NoAudit(), NfTrustPolicy(automatic_types=frozenset({"AMF"})))
    scp = LabScp(SCP, watch, hub.report)
    for number, now in enumerate(phases(traffic)):
        windows(source, now, watch)
        action = scp.finish_window()["amf-1"][0].value
        if number >= NORMAL_WINDOWS:
            result.actions.append(action)
        if action == "isolate":
            result.isolated_after.append(number + 1 - NORMAL_WINDOWS)
            return


def phases(traffic: Traffic) -> Iterator[Traffic]:
    """Return the traffic of each window."""
    yield from [Traffic(NORMAL_RATE)] * NORMAL_WINDOWS
    yield from [traffic] * ATTACK_WINDOWS


def main() -> None:
    """Run the chosen measurements and print Markdown tables."""
    parser = argparse.ArgumentParser(description="Measure the checks between network functions.")
    parser.add_argument("--only", choices=("network", "detection"))
    only = parser.parse_args().only
    print(f"{platform.system()} {platform.machine()}, Python {platform.python_version()}, "
          f"{ssl.OPENSSL_VERSION}")
    if only != "detection":
        print(f"\n{ROUNDS * REQUESTS} requests for each row, one at a time, new order each round\n")
        with tempfile.TemporaryDirectory() as folder:
            lab = Lab(Path(folder))
            latency(lab)
            parts(lab)
            attacks(lab)
    if only != "network":
        detection()


if __name__ == "__main__":
    main()
