#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Measure what checks between network functions cost and stop (sba extra).

Requests travel over real HTTP/2 connections with TLS 1.3 on this computer. The network
functions, the traffic, and the attacks are synthetic.
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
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
    SubscriberRegister,
)
from security_hub.hub.network_functions import jws  # noqa: E402
from security_hub.hub.network_functions.http2 import (  # noqa: E402
    Handler,
    Http2Client,
    Http2Server,
    Request,
    Response,
    _Link,
    function_context,
)
from security_hub.hub.network_functions.nf_certificates import (  # noqa: E402
    ProofVerifier,
    issue_nf_certificate,
    sign_with_certificate,
)
from security_hub.hub.network_functions.sba_service import (  # noqa: E402
    PROOF,
    TARGET,
    NrfService,
    ScpService,
    StatusNotifier,
    token_request,
)
from security_hub.hub.network_functions.sba import Consumer  # noqa: E402
from security_hub.hub.network_functions.subscribers import AmfRegistration, AuthEvent  # noqa: E402
from security_hub.hub.network_functions.udm_service import UdmService  # noqa: E402

HOME, SDM, UECM, UEAU, SLICE = "001-01", "nudm-sdm", "nudm-uecm", "nudm-ueau", "1"
NRF, AMF, SMF, UDM, SCP, SPARE, AUSF = (
    NfIdentity(f"{number:08x}-0000-4000-8000-000000000000", kind, HOME)
    for number, kind in enumerate(("NRF", "AMF", "SMF", "UDM", "SCP", "AMF", "AUSF"), 1)
)
DATA = {"subscribedUeAmbr": {"uplink": "1 Gbps", "downlink": "2 Gbps"}}
SUPI, NETWORK = "imsi-001010000000001", "5G:mnc001.mcc001.3gppnetwork.org"
READ = f"/{SDM}/v2/{SUPI}/am-data"
REGISTER = f"/{UECM}/v1/{SUPI}/registrations/amf-3gpp-access"
CONFIRM = f"/{UEAU}/v1/{SUPI}/auth-events"
SERVICES = {
    SDM: frozenset({"AMF", "SMF"}), UECM: frozenset({"AMF"}), UEAU: frozenset({"AUSF"})
}
ADDRESS = "https://udm.example"
ROUNDS, REQUESTS = 10, 200
Headers = dict[str, str]


class NoAudit(AuditLog):
    """Keeps only the last reason, to show the cost of the checks without the log."""

    def __init__(self) -> None:
        """Open no file."""
        self.last = ""

    def append(self, **fields: str) -> dict[str, object]:
        """Remember why, and drop the record."""
        self.last = fields["reason"]
        return dict(fields)


class WatchedAudit(AuditLog):
    """The real log. It also remembers the last reason."""

    last = ""

    def append(self, **fields: str) -> dict[str, object]:
        """Write the record."""
        self.last = fields["reason"]
        return super().append(**fields)


# --- HTTP/2 without TLS, only to compare with -----------------------------------------


class PlainServer:
    """Answers everybody. The library has no such server on purpose."""

    def __init__(self, handler: Handler) -> None:
        self._server = Http2Server.__new__(Http2Server)
        self._server._handler = handler
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port: int = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        """Serve each connection in its own thread."""
        while True:
            link, _ = self._listener.accept()
            threading.Thread(target=self._serve, args=(link,), daemon=True).start()

    def _serve(self, link: socket.socket) -> None:
        """Answer the requests of one connection."""
        link.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with link:
            self._server._answer_all(_Link(link, client=False), AMF)  # type: ignore[arg-type]


class PlainClient(Http2Client):
    """Connects without TLS."""

    def __init__(self, port: int) -> None:
        unused = ssl.create_default_context()
        unused.minimum_version = ssl.TLSVersion.TLSv1_3
        super().__init__("127.0.0.1", port, unused, "")

    def _usable_link(self) -> _Link:
        """Open the connection once."""
        if not self._link:
            raw = socket.create_connection(self._address, 5)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._link = _Link(raw, client=True)  # type: ignore[arg-type]
        return self._link


# --- The levels that are compared -----------------------------------------------------


@dataclass(frozen=True)
class Level:
    """One level of protection."""

    port: int
    server: NfIdentity | None  # None is a server without TLS
    audit: NoAudit | WatchedAudit | FileAudit | None = None

    @property
    def proxied(self) -> bool:
        """Return whether requests go through the proxy."""
        return self.server is SCP


class Lab:
    """Certificates, an NRF, and one server for each level of protection."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder
        self.authority = LabCertificateAuthority()
        (folder / "ca.pem").write_bytes(self.authority.certificate_pem)
        revoked = self.authority.revocation_list()
        (folder / "revoked.pem").write_bytes(revoked)
        self.keys: dict[str, tuple[jws.Es256Key, bytes]] = {}
        self._paths: dict[tuple[str, int], tuple[Path, Path]] = {}
        self.nrf_pem = new_key()[0]
        self.nrf_key = jws.Es256Key(self.nrf_pem, "nrf")
        slices = frozenset({SLICE})
        strict = NfProfile(UDM, slices, SERVICES)
        # 3GPP does not ask the producer to check the consumer's type again
        loose = NfProfile(UDM, slices, dict.fromkeys(SERVICES, frozenset({"AMF", "SMF", "AUSF"})))
        profiles = [NfProfile(who, slices) for who in (AMF, SMF, SCP, SPARE, AUSF)]
        self.audit = WatchedAudit(folder / "audit.jsonl", b"k" * 32)
        self.nrf = LabNrf(NRF, self.nrf_key, self.audit, [*profiles, strict])
        self.wrong_nrf = LabNrf(NRF, self.nrf_key, self.audit, [*profiles, loose])
        self.old_nrf = LabNrf(  # Issues tokens that have already expired
            NRF, self.nrf_key, NoAudit(), [*profiles, strict], clock=lambda: time.time() - 200
        )
        for nrf in (self.nrf, self.wrong_nrf, self.old_nrf):
            for who in (AMF, SMF, UDM, SCP, SPARE, AUSF):
                nrf.register(who)
        self.callers = CallerCheck(
            "UDM", proxies={SCP.instance_id},
            verify_proof=ProofVerifier(self.authority.certificate_pem, lambda: revoked),
        )
        some = NoAudit()
        token_only = self.producer(loose, some, None)
        full = self.producer(strict, self.audit, self.callers)
        self.nrf.subscribe(full.isolation_changed)
        udm = UdmService(full, NRF.instance_id, SubscriberRegister(), {"am-data": DATA})
        proxy = LabScp(
            SCP, SignalingWatch({
                "AMF": SignalingBaseline.learn([10_000] * 20, [0] * 20, {("UDM", SDM)}),
            }),
            NfTrustController(self.nrf, self.audit, NfTrustPolicy()).report,
        )

        def anyone(_caller: NfIdentity, _request: Request) -> Response:
            return Response(200, {"content-type": "application/json"}, json.dumps(DATA).encode())

        def any_subscriber(caller: NfIdentity, request: Request) -> Response:
            """Check the token as 3GPP asks, but not whose data it is."""
            given = request.headers.get("authorization", "").removeprefix("Bearer ")
            try:
                token_only.handle(caller, given, request.path.split("/")[1], None)
            except SbaError:
                return Response(403, {}, b"{}")
            return anyone(caller, request)

        direct = self.serve(UDM, udm.handle)
        self.nrf_port = self.serve(NRF, NrfService(self.nrf, "").handle)
        scp = ScpService(proxy, NRF.instance_id, {
            ADDRESS: ("UDM", lambda: self.client(SCP, Level(direct, UDM))),
        })
        self.levels = {
            "HTTP/2 without TLS or checks": Level(PlainServer(anyone).port, None),
            "Mutual TLS only": Level(self.serve(UDM, anyone), UDM),
            "Mutual TLS and token": Level(self.serve(UDM, any_subscriber), UDM, some),
            "All checks and audit log": Level(direct, UDM, self.audit),
            "All checks, through the watching proxy": Level(
                self.serve(SCP, scp.handle), SCP, self.audit
            ),
        }

    def producer(
        self, profile: NfProfile, audit: AuditLog, callers: CallerCheck | None
    ) -> LabProducer:
        """Return a producer that trusts the NRF's public key."""
        return LabProducer(
            profile, NRF.instance_id, {"nrf": self.nrf_key.public}, audit, callers=callers
        )

    def attach(self, level: Level) -> None:
        """Let the subscriber authenticate, and the AMF take over, at a UDM."""
        if level.audit is None or level.proxied:
            return  # Without checks, or the UDM behind it is prepared already
        self.authenticate(level)
        client = self.client(AMF, level)
        status = client.request(
            "PUT", REGISTER, json_headers(token(self, AMF, UECM)), registration(AMF)
        ).status
        client.close()
        if status not in (200, 201):
            raise SystemExit(f"the AMF could not take over the subscriber: status {status}")

    def authenticate(self, level: Level) -> None:
        """Report a successful authentication of the subscriber."""
        client = self.client(AUSF, level)
        moment = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        status = client.request("POST", CONFIRM, json_headers(token(self, AUSF, UEAU)), json.dumps({
            "nfInstanceId": AUSF.instance_id, "success": True, "authType": "5G_AKA",
            "timeStamp": moment, "servingNetworkName": NETWORK,
        }).encode()).status
        client.close()
        if status not in (200, 201):
            raise SystemExit(f"the authentication was not accepted: status {status}")

    def files(self, who: NfIdentity, authority: LabCertificateAuthority) -> tuple[Path, Path]:
        """Create a function's certificate once, and return the paths for TLS."""
        name = who.instance_id, id(authority)
        if name not in self._paths:
            key, public = new_key()
            certificate = issue_nf_certificate(authority, who, public)
            if authority is self.authority:
                self.keys[who.instance_id] = jws.Es256Key(key, "own"), certificate
            stem = self._folder / str(len(self._paths))
            self._paths[name] = stem.with_suffix(".pem"), stem.with_suffix(".key")
            self._paths[name][0].write_bytes(certificate)
            self._paths[name][1].write_bytes(key)
        return self._paths[name]

    def context(
        self, who: NfIdentity, authority: LabCertificateAuthority | None = None,
        *, server: bool,
    ) -> ssl.SSLContext:
        """Return a function's TLS settings."""
        return function_context(
            *self.files(who, authority or self.authority), self._folder / "ca.pem",
            server=server, revoked=self._folder / "revoked.pem",
        )

    def serve(self, who: NfIdentity, handler: Handler) -> int:
        """Start a server and return its port."""
        return Http2Server(handler, self.context(who, server=True)).start().port

    def client(
        self, who: NfIdentity, level: Level, authority: LabCertificateAuthority | None = None
    ) -> Http2Client:
        """Return a connection to one level."""
        if level.server is None:
            return PlainClient(level.port)
        return Http2Client(
            "127.0.0.1", level.port, self.context(who, authority, server=False),
            level.server.instance_id,
        )

    def proof(self, who: NfIdentity) -> str:
        """Return a function's own proof."""
        self.files(who, self.authority)
        key, certificate = self.keys[who.instance_id]
        return sign_with_certificate(key, certificate, who, {"UDM"})

    def headers(self, token: str, level: Level, signer: NfIdentity = AMF) -> Headers:
        """Return the headers of a request, with the signer's proof for a proxy."""
        result = {"authorization": f"Bearer {token}"} if token else {}
        if level.proxied:
            result |= {TARGET: ADDRESS, PROOF: self.proof(signer)}
        return result


def get(client: Http2Client, headers: Headers, path: str = READ) -> Response:
    """Ask for data of one subscriber."""
    return client.request("GET", path, headers)


def json_headers(good: str) -> Headers:
    """Return the headers of a request with a JSON body."""
    return {"authorization": f"Bearer {good}", "content-type": "application/json"}


def registration(who: NfIdentity) -> bytes:
    """Return an AMF's claim that it serves the subscriber."""
    return json.dumps({
        "amfInstanceId": who.instance_id, "ratType": "NR", "deregCallbackUri": "https://amf.example",
        "guami": {"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": who.instance_id[2:8]},
    }).encode()


# --- Measurements ---------------------------------------------------------------------


def latency(lab: Lab) -> None:
    """Measure one request after another at each level, in turns."""
    times: dict[str, list[float]] = {name: [] for name in lab.levels}
    for level in lab.levels.values():
        lab.attach(level)
    clients = {name: lab.client(AMF, level) for name, level in lab.levels.items()}
    for name, client in clients.items():  # Warm up, and check that good requests pass
        for _ in range(50):
            if get(client, lab.headers(token(lab), lab.levels[name])).status != 200:
                raise SystemExit(f"{name}: a good request was refused")
    for number in range(ROUNDS):
        order = list(clients)
        random.Random(number).shuffle(order)
        for name in order:
            good = token(lab)
            for _ in range(REQUESTS):
                start = time.perf_counter()  # The proof is made for each request
                answer = get(clients[name], lab.headers(good, lab.levels[name]))
                times[name].append((time.perf_counter() - start) * 1e6)
                if answer.status != 200:
                    raise SystemExit(f"{name}: a good request was refused")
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
    """Measure each check alone, without a network, and one token over the network."""
    good, proof = token(lab), lab.proof(AMF)
    profile = NfProfile(UDM, frozenset({SLICE}), {SDM: frozenset({"AMF"})})
    # The proof is used for longer than it lives, so this clock stands still
    now = time.time()
    producer = LabProducer(
        profile, NRF.instance_id, {"nrf": lab.nrf_key.public}, NoAudit(),
        callers=lab.callers, clock=lambda: now,
    )
    watch = SignalingWatch({"AMF": SignalingBaseline.learn([10] * 20, [0] * 20, ())})
    record = dict.fromkeys(
        ("event", "subject", "target", "outcome", "reason", "policy_version"), "lab"
    )
    register, amf = crowd(100_000)
    remote = lab.client(AMF, Level(lab.nrf_port, NRF))
    form = token_request(AMF, "UDM", SDM, SLICE)
    if remote.request(*form).status != 200:
        raise SystemExit("the NRF refused a good token request")
    print("\n| One step | Median |\n| --- | --- |")
    for name, step in {
        "Check a token (ES256) and its claims": lambda: producer.handle(AMF, good, SDM, SLICE),
        "The same, with the consumer's proof and certificate": lambda: producer.handle(
            SCP, good, SDM, SLICE, proof=proof),
        "Check who serves the subscriber, among 100,000": lambda: register.read(
            SUPI, "am-data", amf, 0),
        "Create the consumer's proof": lambda: lab.proof(AMF),
        "Write one audit record": lambda: lab.audit.append(**record),
        "Count one request in the proxy": lambda: watch.observe(AMF, ("UDM", SDM), False),
        "Issue a token, with its audit record": lambda: token(lab),
        "Get a token from the NRF over HTTP/2": lambda: remote.request(*form),
    }.items():
        values = []
        for _ in range(2_000):
            start = time.perf_counter()
            step()
            values.append((time.perf_counter() - start) * 1e6)
        print(f"| {name} | {statistics.median(values):.1f} µs |")
    remote.close()


def crowd(number: int) -> tuple[SubscriberRegister, Consumer]:
    """Return a register in which one AMF serves many subscribers."""
    register, amf = SubscriberRegister(), Consumer(AMF.instance_id, "AMF", HOME)
    ausf = Consumer(AUSF.instance_id, "AUSF", HOME)
    claimed = AmfRegistration(AMF.instance_id, (HOME, "000001"))
    for item in range(1, number + 1):
        name = f"imsi-00101{item:010d}"
        register.confirm(name, AuthEvent(AUSF.instance_id, True, 0, NETWORK), ausf, 0)()
        register.register(name, "amf-3gpp-access", claimed, amf, 0)()
    return register, amf


@dataclass(frozen=True)
class Attack:
    """One attack, and the reasons for which it may be stopped."""

    label: str
    who: NfIdentity
    token: str
    reasons: tuple[str, ...]
    path: str = READ
    signer: NfIdentity | None = None  # Whose proof goes to the proxy, if not the sender's
    authority: LabCertificateAuthority | None = None
    takes_over: bool = False  # Not a read, but a claim to serve the subscriber


LATE = "A valid AMF takes over a subscriber just after an authentication"


def attacks(lab: Lab) -> None:
    """Send each attack over the network at each level, and show which ones get through.

    An attack that is stopped for another reason than the expected one ends the program,
    so that no result looks right by accident.
    """
    issued, misissued = token(lab), lab.wrong_nrf.request_token(SMF, "UDM", UECM, SLICE)
    expired, forged = lab.old_nrf.request_token(AMF, "UDM", SDM, SLICE), sign_forged(issued)
    other = "403 without a cause"  # What a proxy sees when a reason stays in the log
    cases = (
        Attack("Certificate from another authority", AMF, issued, (),
               authority=LabCertificateAuthority("Another authority")),
        Attack("No token", AMF, "", ("token_missing",)),
        Attack("Changed token", AMF, forged, ("token_not_authentic",), REGISTER),
        Attack("Expired token", AMF, expired, ("token_expired",)),
        Attack("Stolen token, and stolen proof at the proxy", SMF, issued,
               ("token_of_another_function", "CCA_VERIFICATION_FAILURE"), signer=AMF),
        Attack("Service that the token does not cover", AMF, issued, ("service_not_allowed",), REGISTER),
        Attack("Token that the NRF issued by mistake", SMF, misissued,
               ("consumer_type_not_allowed",), REGISTER),
        Attack("A valid AMF reads a subscriber of another AMF", SPARE, token(lab, SPARE),
               ("subscriber_not_served",)),
        Attack("A valid SMF reads data that only an AMF needs", SMF, token(lab, SMF),
               ("data_not_allowed",)),
        Attack("A valid AMF takes over a subscriber of another AMF", SPARE, token(lab, SPARE, UECM),
               ("reauthentication_required",), REGISTER, takes_over=True),
        Attack(LATE, SPARE, token(lab, SPARE, UECM), (), REGISTER, takes_over=True),
        Attack("Isolated function with a valid token", AMF, issued, ("function_isolated", other)),
    )
    print("\n| Attack | " + " | ".join(lab.levels) + " |\n| --- |" + " --- |" * len(lab.levels))
    stopped, checked = dict.fromkeys(lab.levels, 0), [x for x in lab.levels.values() if x.audit]
    for case in cases:
        for level in checked:
            lab.attach(level)
        if case.label.startswith("Isolated"):
            lab.nrf.isolate(AMF.instance_id, keep_last=False)
        row = []
        for name, level in lab.levels.items():
            if case.label == LATE and level.audit:
                for udm in checked:  # The attack before this one has taken the subscriber
                    lab.attach(udm)
                    if not udm.proxied:
                        lab.authenticate(udm)
            passed = attempt(lab, case, name, level)
            stopped[name] += not passed
            row.append("gets through" if passed else "stopped")
        print(f"| {case.label} | " + " | ".join(row) + " |")
    print("| **Stopped** | " + " | ".join(f"**{n} of {len(cases)}**" for n in stopped.values()) + " |")


def attempt(lab: Lab, case: Attack, name: str, level: Level) -> bool:
    """Send one attack, and return whether it gets through."""
    if level.audit:
        level.audit.last = ""
    client = lab.client(case.who, level, case.authority)
    headers = lab.headers(case.token, level, case.signer or case.who)
    try:
        if case.takes_over:
            headers["content-type"] = "application/json"
            answer = client.request("PUT", case.path, headers, registration(case.who))
        else:
            answer = get(client, headers, case.path)
        status = answer.status
        # The proxy writes no record of its own, so its answer gives the reason
        reason = (level.audit.last if level.audit else "") or (
            "" if status < 300 else json.loads(answer.body).get("cause", f"{status} without a cause")
        )
    except OSError as error:  # TLS refused the connection
        status, reason = 0, type(error).__name__
    finally:
        client.close()
    passed = 200 <= status < 300
    if not passed and (reason not in case.reasons if case.reasons else status != 0):
        raise SystemExit(f"{case.label}, {name}: stopped for another reason: {reason}")
    return passed


def sign_forged(good: str) -> str:
    """Return the token with a wider scope and the old signature."""
    head, claims, signature = good.split(".")
    changed = jws.decode(claims).replace(SDM.encode(), UECM.encode())
    return f"{head}.{jws.encode(changed)}.{signature}"


# --- The C++ programs -------------------------------------------------------------------


class FileAudit:
    """The log of another program. ``last`` is the newest reason since it was set."""

    def __init__(self, path: Path) -> None:
        self._path, self._seen = path, 0

    @property
    def last(self) -> str:
        """Return the newest reason."""
        lines = self._path.read_text().splitlines()
        return json.loads(lines[-1])["reason"] if len(lines) > self._seen else ""

    @last.setter
    def last(self, _value: str) -> None:
        """Forget the records so far."""
        self._seen = len(self._path.read_text().splitlines())


class Native:
    """The C++ producer and proxy, with the same certificates and policy as the Python ones."""

    def __init__(self, lab: Lab, folder: Path, programs: Path) -> None:
        from cryptography.hazmat.primitives import serialization

        self._lab, self._folder, self._programs = lab, folder, programs
        self._started: list[subprocess.Popen[str]] = []
        (folder / "nrf.pem").write_bytes(lab.nrf_key._public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ))
        (folder / "audit.key").write_bytes(b"k" * 32)
        log = folder / "native.jsonl"
        producer = self._start(UDM, producer={
            "nrf_id": NRF.instance_id, "nrf_keys": {"nrf": str(folder / "nrf.pem")},
            "slices": [SLICE], "services": {name: sorted(types) for name, types in SERVICES.items()},
            "proxies": [SCP.instance_id], "contents": {"am-data": DATA},
            "audit": {"path": str(log), "key": str(folder / "audit.key")},
        })
        proxy = self._start(SCP, proxy={
            "nrf_id": NRF.instance_id, "hub_id": SPARE.instance_id,
            "usual": {"AMF": [["UDM", SDM]]}, "routes": {ADDRESS: {
                "type": "UDM", "host": "127.0.0.1", "port": producer, "id": UDM.instance_id,
            }},
        })
        (folder / "nrf.key").write_bytes(lab.nrf_pem)
        nrf_log = str(folder / "native-nrf.jsonl")
        nrf = self._start(NRF, nrf={
            "hub_id": SPARE.instance_id, "key": str(folder / "nrf.key"), "kid": "nrf",
            "profiles": [
                {"id": AMF.instance_id, "type": "AMF", "slices": [SLICE]},
                {"id": UDM.instance_id, "type": "UDM", "slices": [SLICE], "services": {SDM: ["AMF"]}},
            ],
            "audit": {"path": nrf_log, "key": str(folder / "audit.key")},
        })
        self.nrf = Level(nrf, NRF)
        for who in (AMF, UDM):
            client = lab.client(who, self.nrf)
            answer = client.request("PUT", f"/nnrf-nfm/v1/nf-instances/{who.instance_id}", {}, json.dumps({
                "nfInstanceId": who.instance_id, "nfType": who.nf_type, "nfStatus": "REGISTERED",
            }).encode())
            client.close()
            if answer.status != 201:
                raise SystemExit("the C++ NRF did not register a function")
        audit = FileAudit(log)
        self.levels = {
            "C++: all checks and audit log": Level(producer, UDM, audit),
            "C++: all checks, through the watching proxy": Level(proxy, SCP, audit),
        }
        notifier = StatusNotifier(
            {name: lab.client(NRF, level) for name, level in self.levels.items()}
        )

        def changed(name: str, isolated: bool) -> None:
            notifier.isolation_changed(name, isolated)
            if not notifier.wait():
                raise SystemExit("the C++ programs did not confirm an isolation")

        lab.nrf.subscribe(changed)

    def _tls(self, who: NfIdentity) -> dict[str, str]:
        """Return the files of one function."""
        certificate, key = self._lab.files(who, self._lab.authority)
        return {
            "certificate": str(certificate), "key": str(key),
            "authority": str(self._folder / "ca.pem"),
        }

    def _start(self, who: NfIdentity, **role: object) -> int:
        """Start one program, and return its port."""
        path = self._folder / f"{who.nf_type}.json"
        revoked = str(self._folder / "revoked.pem")
        path.write_text(json.dumps({"tls": {**self._tls(who), "revoked": revoked}, **role}))
        program = subprocess.Popen(
            [str(self._programs / "sba-native"), str(path)], stdout=subprocess.PIPE, text=True
        )
        self._started.append(program)
        assert program.stdout
        return int(program.stdout.readline().split()[-1])

    def close(self) -> None:
        """Stop the programs."""
        for program in self._started:
            program.terminate()
            program.wait()

    def load(
        self, level: Level, at_once: int, count: int, request: dict[str, object] | None = None
    ) -> dict[str, float]:
        """Send requests from a C++ client, which itself needs little time."""
        assert level.server
        path = self._folder / "load.json"
        path.write_text(json.dumps({
            "tls": self._tls(AMF), "host": "127.0.0.1", "port": level.port,
            "id": level.server.instance_id, "count": count, "at_once": at_once,
            **(request or {
                "path": READ, "headers": self._lab.headers(token(self._lab), level),
            }),
        }))
        result = json.loads(subprocess.run(
            [str(self._programs / "sba-bench"), str(path)], check=True, stdout=subprocess.PIPE
        ).stdout)
        if result["statuses"] != {"200": count}:
            raise SystemExit(f"a good request was refused: {result['statuses']}")
        return result


def compare(lab: Lab, native: Native) -> None:
    """Measure Python against C++ with the same client, in turns."""
    levels = {
        "Python, all checks": lab.levels["All checks and audit log"],
        "C++, all checks": native.levels["C++: all checks and audit log"],
        "Python, through the proxy": lab.levels["All checks, through the watching proxy"],
        "C++, through the proxy": native.levels["C++: all checks, through the watching proxy"],
        "Python, a token from the NRF": Level(lab.nrf_port, NRF),
        "C++, a token from the NRF": native.nrf,
    }
    method, path, headers, body = token_request(AMF, "UDM", SDM, SLICE)
    ask = {"method": method, "path": path, "headers": headers, "body": body.decode()}
    for level in levels.values():
        lab.attach(level)
    results: dict[tuple[str, int], list[dict[str, float]]] = {}
    for number in range(ROUNDS // 2):
        order = [(name, at_once) for name in levels for at_once in (1, 32)]
        random.Random(number).shuffle(order)
        for name, at_once in order:
            count = 500 if name.startswith("Python") else 2_000
            results.setdefault((name, at_once), []).append(
                native.load(levels[name], at_once, count, ask if "token" in name else None)
            )

    def middle(name: str, at_once: int, value: str) -> float:
        return statistics.median(run[value] for run in results[name, at_once])

    print("\nWith a C++ client that sends the same token and proof again; medians of "
          f"{ROUNDS // 2} runs\n\n| Version | Median, one at a time | 99% | "
          "Requests per second, 32 at once |\n| --- | --- | --- | --- |")
    for name in levels:
        print(f"| {name} | {middle(name, 1, 'median_us'):.0f} µs | "
              f"{middle(name, 1, 'p99_us'):.0f} µs | {middle(name, 32, 'per_second'):,.0f} |")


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
    nrf = LabNrf(
        NRF, jws.HmacKey(b"k" * 32, "nrf"), NoAudit(), [NfProfile(who, slices) for who in (AMF, SPARE)]
    )
    nrf.register(AMF)
    nrf.register(SPARE)
    hub = NfTrustController(nrf, NoAudit(), NfTrustPolicy(automatic_types=frozenset({"AMF"})))
    scp = LabScp(SCP, watch, hub.report)
    for number, now in enumerate(phases(traffic)):
        windows(source, now, watch)
        action = scp.finish_window()[AMF.instance_id][0].value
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
    parser.add_argument("--native", type=Path, help="folder with the C++ programs, to compare")
    options = parser.parse_args()
    only = options.only
    print(f"{platform.system()} {platform.machine()}, Python {platform.python_version()}, "
          f"{ssl.OPENSSL_VERSION}")
    if only != "detection":
        print(f"\n{ROUNDS * REQUESTS} requests for each row, one at a time, new order each round\n")
        with tempfile.TemporaryDirectory() as folder:
            lab = Lab(Path(folder))
            latency(lab)
            parts(lab)
            if options.native:
                native = Native(lab, Path(folder), options.native.resolve())
                try:
                    compare(lab, native)
                    lab.levels |= native.levels
                    attacks(lab)
                finally:
                    native.close()
            else:
                attacks(lab)
    if only != "network":
        detection()


if __name__ == "__main__":
    main()
