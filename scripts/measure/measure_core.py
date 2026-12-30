#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Connect the AUSF of free5GC, unchanged, to the lab NRF and the lab UDM.

free5GC is an open-source 5G core. This script starts its AUSF as it was built from source,
and records what works and what does not:

1. The AUSF talks to the lab NRF directly.
2. A small adapter stands beside the AUSF and does only what the AUSF itself lacks: it shows
   the AUSF's certificate, says in free5GC's own way that tokens are needed (``customInfo``),
   and gives the AUSF addresses without TLS on this computer, as a service mesh does.
   All decisions are still made by the lab NRF and the lab UDM.

The part of an AMF and of a phone is played by this script. The authentication vector holds
random numbers instead of keys from a SIM, so this tests the interfaces between the network
functions, and not the cryptography of 5G AKA. No radio takes part.

As a producer, this AUSF accepts only tokens signed with RS512. The lab NRF signs with ES256,
which TS 33.210 requires and prefers. So the script also signs an RS512 token of its own, only
to reach the part of the AUSF that uses the lab NRF and the lab UDM.

Build the AUSF first, in a copy of https://github.com/free5gc/free5gc:
``cd NFs/ausf && go build -o ausf ./cmd``. Then run this script with ``--ausf PATH``.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import platform
import re
import secrets
import signal
import socket
import subprocess
import tempfile
import time
from contextlib import suppress
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from measure_sba import PlainClient, PlainServer, WatchedAudit

from security_hub.clearance.certificates import LabCertificateAuthority, new_key  # noqa: E402
from security_hub.hub import (  # noqa: E402
    CallerCheck, LabNrf, LabProducer, NfAddress, NfIdentity, NfProfile, SbaError, SubscriberRegister,
)
from security_hub.hub.network_functions import jws  # noqa: E402
from security_hub.hub.network_functions.http2 import (  # noqa: E402
    Http2Client, Http2Server, Request, Response, function_context,
)
from security_hub.hub.network_functions.nf_certificates import issue_nf_certificate  # noqa: E402
from security_hub.hub.network_functions.sba_service import (  # noqa: E402
    NOTIFY, NrfService, answer, refusal, token_request,
)
from security_hub.hub.network_functions.udm_service import UdmService  # noqa: E402

HOME, SLICE = "208-93", "1-010203"  # The test network of free5GC
NRF, AUSF, UDM, AMF, HUB = (
    NfIdentity(f"{number:08x}-0000-4000-8000-000000000000", kind, HOME)
    for number, kind in enumerate(("NRF", "AUSF", "UDM", "AMF", "HUB"), 1)
)
SUPI = "imsi-208930000000001"
SUCI = "suci-0-208-93-0000-0-0-0000000001"
NETWORK = "5G:mnc093.mcc208.3gppnetwork.org"
REGISTRATION = f"/nudm-uecm/v1/{SUPI}/registrations/amf-3gpp-access"
VECTOR = re.compile(r"/nudm-ueau/v1/[^/]+/security-information/generate-auth-data")
CONFIG = """info: {{version: 1.0.3, description: lab}}
configuration:
  nfInstanceId: {id}
  sbi:
    scheme: http
    registerIPv4: 127.0.0.1
    bindingIPv4: 127.0.0.1
    port: {port}
    tls: {{verify: false, pem: {pem}, key: {key}}}
  serviceNameList: [nausf-auth]
  nrfUri: {nrf}
  nrfCertPem: {nrf_pem}
  plmnSupportList: [{{mcc: 208, mnc: 93}}]
  groupId: ausfGroup001
  eapAkaSupiImsiPrefix: false
logger: {{enable: true, level: info, reportCaller: false}}
"""


@dataclass
class Vector:
    """An authentication vector with random numbers, as a UDM returns it (TS 29.503)."""

    rand: str = field(default_factory=lambda: secrets.token_hex(16))
    autn: str = field(default_factory=lambda: secrets.token_hex(16))
    result: str = field(default_factory=lambda: secrets.token_hex(16))  # XRES*
    key: str = field(default_factory=lambda: secrets.token_hex(32))  # K_AUSF


class Lab:
    """The lab NRF and UDM with certificates, and the AUSF of free5GC as a program."""

    def __init__(self, folder: Path, program: Path, native: Path | None = None) -> None:
        self._folder, self._program = folder, program
        self._authority = LabCertificateAuthority()
        (folder / "ca.pem").write_bytes(self._authority.certificate_pem)
        self._paths = {who.nf_type: self._certificate(who) for who in (NRF, AUSF, UDM, AMF, HUB)}
        self._rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        (folder / "test-issuer.pem").write_bytes(self._test_issuer())
        self._nrf_pem = new_key()[0]
        key = jws.Es256Key(self._nrf_pem, "nrf")
        self.audit = WatchedAudit(folder / "audit.jsonl", b"k" * 32)
        self.requests: list[tuple[str, str, int]] = []
        self.vector, self.last_token = Vector(), ""
        slices = frozenset({SLICE})
        profile = NfProfile(UDM, slices, {
            "nudm-ueau": frozenset({"AUSF"}), "nudm-uecm": frozenset({"AMF"}),
        }, address=NfAddress("udm.example", 443, {"nudm-ueau": "1.3.0"}))
        self.nrf = LabNrf(
            NRF, key, self.audit, self.nrf_profiles(profile),
            callers=CallerCheck("NRF"),
        )
        self.nrf.register(UDM)
        self.nrf.register(AMF)
        self._producer = LabProducer(
            profile, NRF.instance_id, {key.kid: key.public}, self.audit, callers=CallerCheck("UDM")
        )
        self.nrf.subscribe(self._producer.isolation_changed)
        self._udm = UdmService(self._producer, NRF.instance_id, SubscriberRegister(), {})
        self.udm_port = self._serve(UDM, self._answer_as_udm)
        self.native: subprocess.Popen[str] | None = None
        if native:
            self.nrf_port = self._start_native(native, [NfProfile(HUB, slices), *self.nrf_profiles(profile)])
        else:
            self.nrf_port = self._serve(NRF, NrfService(self.nrf, HUB.instance_id).handle)

    @staticmethod
    def nrf_profiles(udm: NfProfile) -> list[NfProfile]:
        """Return what the operator allows each function."""
        return [
            NfProfile(AUSF, udm.slices, {"nausf-auth": frozenset({"AMF"})}),
            NfProfile(AMF, udm.slices), udm,
        ]

    def _start_native(self, program: Path, profiles: list[NfProfile]) -> int:
        """Start the NRF in C++ with the same rules, and register the lab functions."""
        key, secret, config = (self._folder / name for name in ("nrf-sign.key", "audit.key", "nrf.json"))
        key.write_bytes(self._nrf_pem)
        secret.write_bytes(b"k" * 32)
        config.write_text(json.dumps({
            "tls": {
                "certificate": str(self._paths["NRF"][0]), "key": str(self._paths["NRF"][1]),
                "authority": str(self._folder / "ca.pem"),
            },
            "listen": {"port": 0},
            "nrf": {
                "hub_id": HUB.instance_id, "key": str(key), "kid": "nrf", "profiles": [{
                    "id": item.identity.instance_id, "type": item.identity.nf_type,
                    "slices": sorted(item.slices),
                    "services": {name: sorted(types) for name, types in item.services.items()},
                    **({"address": asdict(item.address)} if item.address else {}),
                } for item in profiles],
                "receivers": [{"host": "127.0.0.1", "port": self.udm_port, "id": UDM.instance_id}],
                "audit": {"path": str(self._folder / "native.jsonl"), "key": str(secret)},
            },
        }))
        self.native = subprocess.Popen([str(program), str(config)], stdout=subprocess.PIPE, text=True)
        assert self.native.stdout
        ready = self.native.stdout.readline()
        if not ready.startswith("listening on port "):
            raise SystemExit("the NRF in C++ did not start")
        port = int(ready.split()[-1])
        for who in (UDM, AMF):
            self.client(who, port, NRF).request(
                "PUT", f"/nnrf-nfm/v1/nf-instances/{who.instance_id}", {}, json.dumps({
                    "nfInstanceId": who.instance_id, "nfType": who.nf_type, "nfStatus": "REGISTERED",
                }).encode())
        return port

    def isolate_the_ausf(self) -> None:
        """Isolate it as the Hub does, over the network."""
        self.client(HUB, self.nrf_port, NRF).request(
            "PUT", f"/lab-isolation/v1/functions/{AUSF.instance_id}?operator=true")

    def nrf_log(self) -> Path:
        """Return the log with the decisions of the NRF."""
        return self._folder / ("native.jsonl" if self.native else "audit.jsonl")

    def _certificate(self, who: NfIdentity) -> tuple[Path, Path]:
        """Write a certificate and its key."""
        key, public = new_key()
        paths = self._folder / f"{who.nf_type}.pem", self._folder / f"{who.nf_type}.key"
        paths[0].write_bytes(issue_nf_certificate(self._authority, who, public))
        paths[1].write_bytes(key)
        return paths

    def _test_issuer(self) -> bytes:
        """Return the certificate with which the AUSF checks the tokens that it receives."""
        now, name = datetime.now(timezone.utc), x509.Name([])
        identity = x509.UniformResourceIdentifier(f"urn:uuid:{NRF.instance_id}")
        return x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(
            self._rsa.public_key()
        ).serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(
            now + timedelta(hours=1)
        ).add_extension(x509.SubjectAlternativeName([identity]), critical=True).sign(
            self._rsa, hashes.SHA256()
        ).public_bytes(serialization.Encoding.PEM)

    def test_token(self) -> str:
        """Sign a token for the AUSF with RS512, the only kind that it accepts."""
        def part(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

        now = int(time.time())
        text = ".".join(part(json.dumps(item).encode()) for item in ({"alg": "RS512", "typ": "JWT"}, {
            "iss": NRF.instance_id, "sub": AMF.instance_id, "aud": "AUSF", "scope": "nausf-auth",
            "iat": now, "exp": now + 60,
        }))
        return f"{text}.{part(self._rsa.sign(text.encode(), padding.PKCS1v15(), hashes.SHA512()))}"

    def _serve(self, who: NfIdentity, handler: Any) -> int:
        """Start a server with mutual TLS, and record what it answers."""
        def record(caller: NfIdentity, request: Request) -> Response:
            result = handler(caller, request)
            path = request.path.partition("?")[0]
            if path != NOTIFY and (who == UDM or caller == AUSF):
                self.requests.append((request.method, path, result.status))
            if who == UDM and "authorization" in request.headers:
                self.last_token = request.headers["authorization"].removeprefix("Bearer ")
            return result

        context = function_context(*self._paths[who.nf_type], self._folder / "ca.pem", server=True)
        return Http2Server(record, context).start().port

    def _answer_as_udm(self, caller: NfIdentity, request: Request) -> Response:
        """Add the vector to the lab UDM, which has none. The check of the token is the same."""
        path = request.path.partition("?")[0]
        if not VECTOR.fullmatch(path):
            return self._udm.handle(caller, request)
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        try:
            self._producer.handle(caller, token, "nudm-ueau", None)
        except SbaError as error:
            return refusal(error, "/nudm-ueau", "nudm-ueau", None)
        return answer(200, {"authType": "5G_AKA", "supi": SUPI, "authenticationVector": {
            "avType": "5G_HE_AKA", "rand": self.vector.rand, "autn": self.vector.autn,
            "xresStar": self.vector.result, "kausf": self.vector.key,
        }})

    def client(self, who: NfIdentity, port: int, server: NfIdentity) -> Http2Client:
        """Return a connection that shows the certificate of a function."""
        context = function_context(*self._paths[who.nf_type], self._folder / "ca.pem", server=False)
        return Http2Client("127.0.0.1", port, context, server.instance_id)

    def adapter(self) -> str:
        """Start the adapter, and return the address that the AUSF gets for the NRF."""
        to_udm = PlainServer(self._pass_on(self.client(AUSF, self.udm_port, UDM), 0))
        to_nrf = PlainServer(self._pass_on(self.client(AUSF, self.nrf_port, NRF), to_udm.port))
        return f"http://127.0.0.1:{to_nrf.port}"

    def _pass_on(self, client: Http2Client, udm_port: int) -> Any:
        """Forward a request, and change the answer where the AUSF needs its own form."""
        def forward(_caller: NfIdentity, request: Request) -> Response:
            result = client.request(request.method, request.path, {
                name: text for name, text in request.headers.items()
                if name in ("authorization", "content-type", "accept")
            }, request.body)
            if self.native and udm_port:  # Requests to the UDM are recorded there
                self.requests.append((request.method, request.path.partition("?")[0], result.status))
            body: Any = json.loads(result.body) if result.body else None
            if request.method == "PUT" and result.status in (200, 201):
                body["customInfo"] = {"oauth2": True}
            for item in body.get("nfInstances", ()) if isinstance(body, dict) else ():
                for service in item.get("nfServices", ()):
                    service.update(scheme="http", ipEndPoints=[
                        {"ipv4Address": "127.0.0.1", "port": udm_port}
                    ])
            headers = {k: v for k, v in result.headers.items() if k != "content-length"}
            return Response(result.status, headers, json.dumps(body).encode() if body else b"")
        return forward

    def start(self, nrf: str) -> tuple[subprocess.Popen[bytes], int, Path]:
        """Start the AUSF with this address for the NRF."""
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        config, log = self._folder / f"{port}.yaml", self._folder / f"{port}.log"
        config.write_text(CONFIG.format(
            id=AUSF.instance_id, port=port, pem=self._paths["AUSF"][0], key=self._paths["AUSF"][1],
            nrf=nrf, nrf_pem=self._folder / "test-issuer.pem",
        ))
        with log.open("wb") as file:
            process = subprocess.Popen(
                [str(self._program), "-c", str(config)], stdout=file, stderr=file, cwd=self._folder
            )
        return process, port, log

    def ask(
        self, port: int, method: str, path: str, body: dict[str, str], token: str
    ) -> tuple[int, dict[str, Any]]:
        """Ask the AUSF as an AMF does."""
        result = PlainClient(port).request(method, path, {
            "content-type": "application/json", "authorization": f"Bearer {token}",
        }, json.dumps(body).encode())
        return result.status, json.loads(result.body or b"{}")

    def token(self, nf_type: str, service: str) -> str:
        """Get a token for the AMF from the lab NRF."""
        result = self.client(AMF, self.nrf_port, NRF).request(
            *token_request(AMF, nf_type, service, SLICE))
        return str(json.loads(result.body)["access_token"])

    def take_over(self) -> int:
        """Register the subscriber at the UDM as an AMF does, and return the status."""
        token = self.token("UDM", "nudm-uecm")
        with_token = {"authorization": f"Bearer {token}", "content-type": "application/json"}
        network = {"mcc": "208", "mnc": "93"}
        return self.client(AMF, self.udm_port, UDM).request("PUT", REGISTRATION, with_token, json.dumps({
            "amfInstanceId": AMF.instance_id, "ratType": "NR",
            "deregCallbackUri": "https://amf.example/callback",
            "guami": {"plmnId": network, "amfId": "cafe00"},
        }).encode()).status


def stop(process: subprocess.Popen[Any]) -> None:
    """End a program that this script has started."""
    process.send_signal(signal.SIGTERM)
    try:
        process.wait(10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def show(step: str, seen: str, *requests: tuple[str, str, int]) -> None:
    """Print one row, and the requests that reached the lab functions."""
    steps = "<br/>".join(f"{method} {path}: {status}" for method, path, status in requests)
    print(f"| {step} | {seen} | {steps or 'none'} |", flush=True)


def wait_for(log: Path, text: str, seconds: float = 10) -> bool:
    """Wait until the AUSF writes a text to its log."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if text in log.read_text(errors="replace"):
            return True
        time.sleep(0.05)
    return False


def last_reason(log: Path) -> str:
    """Return the reason in the last record of an audit log."""
    return str(json.loads(log.read_text().splitlines()[-1])["reason"])


def link_of(body: dict[str, Any]) -> str:
    """Return the address for the answer of the phone. TS 29.571 allows one link or a list."""
    found = body["_links"]["5g-aka"]
    return str((found[0] if isinstance(found, list) else found)["href"])


def alone(lab: Lab) -> None:
    """Part 1: without the adapter."""
    process, _, log = lab.start(f"https://127.0.0.1:{lab.nrf_port}")
    try:
        refused = wait_for(log, "tls: certificate required")
    finally:
        stop(process)
    show("The AUSF alone registers", "Refused: it shows no certificate" if refused else "Not refused",
         *lab.requests)


def beside_an_adapter(lab: Lab) -> None:
    """Part 2: registration, tokens, discovery, one authentication, and three attacks."""
    def new_requests() -> list[tuple[str, str, int]]:
        found, lab.requests = lab.requests, []
        return found

    new_requests()
    process, port, log = lab.start(lab.adapter())
    try:
        if not wait_for(log, "OAuth2 setting receive from NRF: true"):
            raise SystemExit(f"the AUSF did not register:\n{log.read_text(errors='replace')}")
        show("The AUSF registers", "Accepted", *new_requests())
        start, who = "/nausf-auth/v1/ue-authentications", {
            "supiOrSuci": SUCI, "servingNetworkName": NETWORK,
        }
        for _ in range(100):  # Its own server starts just after the registration
            with suppress(OSError):
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            time.sleep(0.05)
        ours = lab.token("AUSF", "nausf-auth")
        status, _ = lab.ask(port, "POST", start, who, ours)
        show("An AMF shows it a token of the lab NRF (ES256)", f"The AUSF answers {status}", *new_requests())
        token = lab.test_token()
        status, body = lab.ask(port, "POST", start, who, token)
        show("An AMF asks for an authentication", f"The AUSF answers {status}", *new_requests())
        if status != 201:
            raise SystemExit(f"{body}\n{log.read_text(errors='replace')}")
        link = re.sub(r"^https?://[^/]+", "", link_of(body))
        status, body = lab.ask(port, "PUT", link, {"resStar": "00" * 16}, token)
        show("The phone gives a wrong answer", f"{status}, {body.get('authResult')}", *new_requests())
        show("The AMF takes the subscriber anyway", f"The lab UDM answers {lab.take_over()}", *new_requests())
        status, body = lab.ask(port, "POST", start, who, token)
        link = re.sub(r"^https?://[^/]+", "", link_of(body))
        new_requests()
        status, body = lab.ask(port, "PUT", link, {"resStar": lab.vector.result}, token)
        show("The phone gives the right answer", f"{status}, {body.get('authResult')}", *new_requests())
        token_of_ausf = lab.last_token
        show("The AMF takes the subscriber", f"The lab UDM answers {lab.take_over()}", *new_requests())
        # The token is real and still valid. Only the certificate is another one
        stolen = lab.client(AMF, lab.udm_port, UDM).request(
            "POST", f"/nudm-ueau/v1/{SUPI}/auth-events",
            {"authorization": f"Bearer {token_of_ausf}", "content-type": "application/json"},
            json.dumps({
                "nfInstanceId": AUSF.instance_id, "success": True, "authType": "5G_AKA",
                "timeStamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "servingNetworkName": NETWORK,
            }).encode())
        show("Another function uses the AUSF's token",
             f"Refused: {stolen.status}, {lab.audit.last}", *new_requests())
        lab.isolate_the_ausf()
        status, _ = lab.ask(port, "POST", start, who, token)
        show("The Hub isolates the AUSF. An AMF asks it again",
             f"The AUSF answers {status}; the NRF says {last_reason(lab.nrf_log())}", *new_requests())
    finally:
        stop(process)
        if lab.native:
            stop(lab.native)


def main() -> None:
    """Run both parts and print the results."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ausf", type=Path, required=True, help="the program built from free5GC")
    parser.add_argument("--commit", required=True, help="the commit of free5GC that it was built from")
    parser.add_argument("--native", type=Path, help="use this build of the NRF in C++")
    options = parser.parse_args()
    program = options.ausf.resolve()
    print(f"{platform.system()} {platform.machine()}, Python {platform.python_version()}")
    print(f"AUSF of free5GC, commit {options.commit}, unchanged. SHA-256 of the program:",
          hashlib.sha256(program.read_bytes()).hexdigest())
    print(f"Lab NRF: {'C++' if options.native else 'Python'}")
    print("\n| Step | Result | What reached the lab NRF and the lab UDM |\n| --- | --- | --- |")
    with tempfile.TemporaryDirectory() as folder:
        lab = Lab(Path(folder), program, options.native)
        alone(lab)
        beside_an_adapter(lab)


if __name__ == "__main__":
    main()
