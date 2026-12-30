#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Run the attacks on the Python services against the C++ proxy and producer too.
"""

import base64
import importlib.util
import json
import os
import random
import signal
import subprocess
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import SkipTest, TestCase

ROOT = Path(__file__).resolve().parents[2]
PROGRAM = Path(os.environ.get("SBA_NATIVE", ROOT / "native/build/sba-native"))
if not PROGRAM.exists():
    raise SkipTest("requires the C++ programs, see native/README.md")
if not all(importlib.util.find_spec(name) for name in ("cryptography", "h2")):
    raise SkipTest("requires the sba extra")

import h2.events  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402

from security_hub.clearance.certificates import LabCertificateAuthority  # noqa: E402
from security_hub.hub import (  # noqa: E402
    LabProducer,
    LabScp,
    SbaError,
    verify_audit_log,
)
from security_hub.hub.audit.audit_log import AuditLog  # noqa: E402
from security_hub.hub.network_functions import jws, sba_service  # noqa: E402

from . import test_sba_service as services  # noqa: E402
from .test_sba_service import (  # noqa: E402
    AMF,
    AMF_2,
    HUB,
    NRF,
    PATH,
    SCP,
    SDM,
    SMF,
    TARGET,
    UDM,
    UDM_PROFILE,
    UECM,
)

CONTENTS = {SDM: {"/sm-data": {"dnn": "internet"}}, UECM: {"": {}}}


class Program:
    """One running C++ program."""

    def __init__(self, settings: dict[str, Any], folder: Path) -> None:
        stem = folder / f"native-{len(list(folder.iterdir()))}"
        stem.with_suffix(".json").write_text(json.dumps(settings))
        self.errors = stem.with_suffix(".err")
        with self.errors.open("w") as errors:
            self.process = subprocess.Popen(
                [str(PROGRAM), str(stem.with_suffix(".json"))], stdout=subprocess.PIPE,
                stderr=errors, text=True,
            )
        assert self.process.stdout
        ready = self.process.stdout.readline()
        if not ready.startswith("listening on port "):
            self.process.wait()
            self.process.stdout.close()
            raise RuntimeError(self.errors.read_text())
        self.port = int(ready.split()[-1])

    def close(self) -> None:
        """Ask it to stop. It has to end without an error, also after an attack."""
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
        code = self.process.wait(10)
        assert self.process.stdout
        self.process.stdout.close()
        if code:
            raise AssertionError(f"exit status {code}: {self.errors.read_text()[-3000:]}")


class NativeTestCase(services.NetworkTestCase):
    """The same network, but the UDM and the proxy are the C++ programs."""

    more: dict[str, Any] = {}

    def settings(self, who: Any, role: str, value: dict[str, Any], port: int) -> dict[str, Any]:
        certificate, key = self.holders[who.instance_id].paths
        return {
            "tls": {
                "certificate": str(certificate), "key": str(key),
                "authority": str(self.folder / "ca.pem"), "revoked": str(self.revoked),
            },
            "listen": {"port": port}, role: value, **self.more,
        }

    def producer_settings(self) -> dict[str, Any]:
        key = self.folder / "nrf-public.pem"
        key.write_bytes(self.nrf_key._public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ))
        secret = self.folder / "audit.key"
        secret.write_bytes(b"k" * 32)
        return {
            "nrf_id": NRF.instance_id, "nrf_keys": {self.nrf_key.kid: str(key)},
            "slices": sorted(UDM_PROFILE.slices),
            "services": {name: sorted(types) for name, types in UDM_PROFILE.services.items()},
            "proxies": [SCP.instance_id],
            "audit": {"path": str(self.producer_log()), "key": str(secret)},
            "contents": CONTENTS,
        }

    def run_program(self, settings: dict[str, Any]) -> Program:
        program = Program(settings, self.folder)
        self.addCleanup(program.close)
        return program

    def start_producer(self, port: int = 0) -> None:
        self.udm_server = self.run_program(
            self.settings(UDM, "producer", self.producer_settings(), port)
        )

    def proxy_settings(self) -> dict[str, Any]:
        def route(kind: str, server: Any, who: Any) -> dict[str, Any]:
            return {"type": kind, "host": "127.0.0.1", "port": server.port, "id": who.instance_id}

        value: dict[str, Any] = {
            "nrf_id": NRF.instance_id, "hub_id": HUB.instance_id,
            "routes": {
                services.ROOT: route("UDM", self.udm_server, UDM),
                "https://nrf.example": route("NRF", self.nrf_server, NRF),
            },
            "usual": {"AMF": [["UDM", SDM]], "SMF": [["UDM", SDM]]},
        }
        if self.limit:
            value["rate"] = {"per_second": self.limit._rate, "burst": self.limit._burst}
        return value

    def start_proxy(self) -> None:
        self.scp_server = self.run_program(self.settings(SCP, "proxy", self.proxy_settings(), 0))
        watch = sba_service.RemoteWatch(
            self.client(HUB, SCP), {"AMF": self.baseline, "SMF": self.baseline}
        )
        self.scp = LabScp(SCP, watch, self.hub.report)

    def producer_log(self) -> Path:
        return self.folder / "native-audit.jsonl"

    @contextmanager
    def failure_is_reported(self) -> Iterator[None]:
        yield
        self.assertIn("changed by something else", self.udm_server.errors.read_text())


class ProducerTests(NativeTestCase, services.ProducerTests):
    """Every test of the Python producer, and what is special here."""

    def test_python_can_verify_and_the_program_continues_the_log(self) -> None:
        token = self.token()
        self.get(AMF, token)
        self.udm_server.close()
        self.start_producer()
        self.get(SMF, token)
        self.assertEqual(verify_audit_log(self.producer_log(), b"k" * 32)[0], 2)
        records = [json.loads(line) for line in self.producer_log().read_text().splitlines()]
        self.assertEqual([item["outcome"] for item in records], ["allow", "deny"])
        self.assertEqual(self.producer_log().stat().st_mode & 0o777, 0o600)
        self.udm_server.close()
        text = self.producer_log().read_text()
        for changed in (text.replace('"deny"', '"allow"'), text[:-1], text + "{}\n"):
            self.producer_log().write_text(changed)
            with self.assertRaisesRegex(RuntimeError, "audit log"):
                self.start_producer()

    def test_wrong_settings_are_refused(self) -> None:
        def start(role: str, value: dict[str, Any], **more: Any) -> None:
            Program({**self.settings(UDM, role, value, 0), **more}, self.folder)

        good = {
            **self.producer_settings(),
            "audit": {"path": str(self.folder / "x"), "key": str(self.folder / "audit.key")},
        }
        proxy = self.proxy_settings()
        for role, value, more in list[Any]([
            ("producer", {**good, "slices": []}, {}), ("producer", {**good, "slices": ["01"]}, {}),
            ("producer", {**good, "slice": ["1"]}, {}), ("producer", {**good, "nrf_keys": {}}, {}),
            ("producer", {**good, "nrf_id": ""}, {}), ("producer", {**good, "proxies": ["x"]}, {}),
            ("producer", {**good, "nrf_keys": {"a": "/missing"}}, {}),
            ("producer", good, {"proxy": proxy}), ("producer", good, {"idle_ms": 0}),
            ("proxy", {**proxy, "rate": {"per_second": 0, "burst": 1}}, {}),
            ("proxy", {**proxy, "hub_id": ""}, {}),
            ("proxy", proxy, {"listen": {"host": "localhost"}}),
        ]):
            with self.subTest(role=role, value=value, more=more):
                with self.assertRaisesRegex(RuntimeError, "sba-native: "):
                    start(role, value, **more)


class ProxyTests(NativeTestCase, services.ProxyTests):
    """Every test of the Python proxy, and what is special here."""

    def test_a_revoked_certificate_ends_both_ways_in(self) -> None:
        """The program reads a changed list within a second, and ends open connections."""
        token, proof = self.token(), self.proof(AMF, "UDM")
        direct = self.client(AMF, UDM)
        headers = {"authorization": f"Bearer {token}"}
        self.assertEqual(direct.request("GET", PATH, headers).status, 200)
        link, _ = self.raw(AMF, self.udm_server.port)
        self.assertEqual(self.through_proxy(AMF, token, proof).status, 200)
        self.revoked.write_bytes(
            self.authority.revoke(self.holders[AMF.instance_id].certificate)
        )
        while link.recv(65_536):  # Closed by the program, or this fails after 5 s
            pass
        for _ in range(100):  # The proxy checks the file at another moment
            try:
                self.client(AMF, SCP).request("GET", "/")
            except OSError:
                break
            time.sleep(0.02)
        for target in (UDM, SCP):
            with self.assertRaises(OSError):
                self.client(AMF, target).request("GET", "/")
        answer = self.through_proxy(SMF, self.token(SMF), self.proof(SMF, "UDM"))
        self.assertEqual(answer.status, 200)
        # A list that cannot be read must not let everybody in
        self.revoked.write_text("damaged")
        time.sleep(1.3)
        with self.assertRaises(OSError):
            self.client(SMF, UDM).request("GET", "/")

    def test_only_the_hub_reads_the_counts(self) -> None:
        path = "/lab-signaling/v1/windows"
        self.expect(self.client(AMF, SCP).request("POST", path), 403)
        self.expect(self.client(HUB, SCP).request("GET", path), 405)
        self.assertEqual(self.scp.finish_window(), {})

    def test_many_requests_share_one_connection(self) -> None:
        """Answers must reach the request that they belong to."""
        self.scp_server.close()
        started = threading.Barrier(8)

        def slow_echo(_caller: Any, request: Any) -> Any:
            return services.Response(200, {"x-path": request.path}, request.body)

        self.udm_server = self.serve(UDM, slow_echo)
        self.start_proxy()

        def ask(number: int) -> None:
            who = (AMF, SMF)[number % 2]
            client = self.client(who, SCP)
            started.wait()
            for turn in range(20):
                body = f"{number}-{turn}-".encode() * (1 + 700 * (turn % 7))
                answer = client.request("POST", f"/x/{number}/{turn}", {TARGET: services.ROOT}, body)
                self.assertEqual((answer.status, answer.body), (200, body))
                self.assertEqual(answer.headers["x-path"], f"/x/{number}/{turn}")

        with ThreadPoolExecutor(8) as pool:
            list(pool.map(ask, range(8)))
        counts = self.scp._watch.finish_window()
        self.assertEqual({item.nf for item in counts}, {AMF, SMF})

    def test_the_proxy_checks_who_answers(self) -> None:
        self.scp_server.close()
        self.udm_server = self.serve(SMF, lambda *_: services.Response(200))
        self.start_proxy()
        answer = self.through_proxy(AMF, "x", None)
        self.expect(answer, 504, "TARGET_NF_NOT_REACHABLE")


class SlowTests(NativeTestCase):
    more = {"request_ms": 300, "idle_ms": 400}

    def test_a_silent_producer_and_an_idle_caller(self) -> None:
        release, calls = threading.Event(), []
        self.addCleanup(release.set)

        def silent(*call: Any) -> Any:
            calls.append(call)
            release.wait(5)
            return services.Response(200)

        self.scp_server.close()
        self.udm_server = self.serve(UDM, silent)
        self.start_proxy()
        start = time.monotonic()
        self.expect(self.through_proxy(AMF, "x", None), 504, "TARGET_NF_NOT_REACHABLE")
        self.assertLess(time.monotonic() - start, 1.5)
        self.assertEqual(len(calls), 1)  # It is never sent twice
        link, _ = self.raw(AMF, self.scp_server.port)
        start = time.monotonic()
        while link.recv(65_536):
            pass
        self.assertLess(time.monotonic() - start, 2)


class RateTests(NativeTestCase, services.RateTests):
    """The limit of the Python proxy, in C++."""


class Http2Tests(NativeTestCase):
    """What a function may do to the program."""

    def alive(self) -> None:
        self.assertEqual(self.get(SMF, self.token(SMF)).status, 200)

    def open_requests(self, count: int) -> tuple[Any, Any]:
        link, state = self.raw(AMF, self.udm_server.port)
        for _ in range(count):
            state.send_headers(state.get_next_available_stream_id(), [
                (":method", "POST"), (":scheme", "https"), (":authority", "x"), (":path", "/"),
            ])
        return link, state

    def test_only_32_requests_can_be_open(self) -> None:
        for count, refused in ((32, 0), (40, 8)):
            link, state = self.open_requests(count)
            state.ping(b"12345678")
            link.sendall(state.data_to_send())
            events: list[Any] = []
            while not any(isinstance(event, h2.events.PingAckReceived) for event in events):
                data = link.recv(65_536)
                self.assertTrue(data)
                events += state.receive_data(data)
            resets = [event for event in events if isinstance(event, h2.events.StreamReset)]
            self.assertEqual(len(resets), refused)
        self.alive()

    def test_many_cancelled_requests_end_the_connection(self) -> None:
        link, state = self.raw(AMF, self.udm_server.port)
        start = time.monotonic()
        with self.assertRaises(OSError):
            for _ in range(500):
                stream = state.get_next_available_stream_id()
                state.send_headers(stream, [
                    (":method", "POST"), (":scheme", "https"), (":authority", "x"), (":path", "/"),
                ])
                state.reset_stream(stream)
                link.sendall(state.data_to_send())
                time.sleep(0.001)
            while link.recv(65_536):
                pass
            raise OSError("ended")
        self.assertLess(time.monotonic() - start, 4)
        self.alive()

    def test_too_long_requests(self) -> None:
        client = self.client(AMF, UDM)
        self.assertEqual(client.request("POST", "/", {}, b"x" * 65_537).status, 413)
        self.assertEqual(client.request("POST", "/", {}, b"x" * 65_536).status, 404)
        with self.assertRaises(OSError):
            client.request("GET", "/", {"x": "y" * 40_000})
        self.assertEqual(client.request("GET", "/").status, 404)

    def test_broken_input_does_not_stop_the_program(self) -> None:
        source = random.Random(1)
        inputs = [b"\0" * 100, b"\xff" * 100, b"GET / HTTP/1.1\r\n\r\n"]
        inputs += [source.randbytes(source.randrange(1, 3_000)) for _ in range(20)]
        for data in inputs:
            link, _ = self.raw(AMF, self.udm_server.port)
            with self.assertRaises(OSError):
                for _ in range(100):
                    link.sendall(data * 10)
                    time.sleep(0.001)
                while link.recv(65_536):
                    pass
                raise OSError("closed")
        self.alive()

    def test_one_function_cannot_take_every_connection(self) -> None:
        links = [self.raw(AMF, self.udm_server.port) for _ in range(16)]
        for link, state in links:  # Wait until each one is counted
            while not any(
                isinstance(event, h2.events.RemoteSettingsChanged)
                for event in state.receive_data(link.recv(65_536))
            ):
                pass
        with self.assertRaises(OSError):
            self.client(AMF, UDM).request("GET", "/")
        self.alive()

    def test_strangers_get_no_connection(self) -> None:
        stranger = services.Holder(self.folder, services.LabCertificateAuthority(), AMF)
        device = services.Holder(self.folder, self.authority, AMF_2)
        key, public = services.new_key()
        device.paths[0].write_bytes(self.authority.issue("device-1", "device", public))
        device.paths[1].write_bytes(key)
        for holder in (stranger, device):
            with self.assertRaises(OSError):
                self.client(holder, UDM).request("GET", "/")
        self.alive()


class SameDecisionTests(NativeTestCase):
    """Both versions must give the same reason for each of many altered requests."""

    def setUp(self) -> None:
        super().setUp()
        self.log = AuditLog(self.folder / "reference.jsonl", b"k" * 32)
        self.random = random.Random(20261230)

    VALUES: tuple[Any, ...] = (
        None, True, 0, 1, -1, 1.5, 2**40, "", "UDM", "AMF", SDM, UECM, f"{UECM} {SDM}", f"{SDM} ",
        [], ["UDM"], [UDM.instance_id], [AMF.instance_id], AMF.instance_id, SMF.instance_id,
        NRF.instance_id, {}, {"mcc": "001", "mnc": "01"}, {"mcc": "002", "mnc": "02"},
        [{"sst": 1, "sd": "0000a1"}], [{"sst": 1}], [{"sst": 1, "sd": "0000A1"}], [[]],
    )

    def alter(self, value: dict[str, Any]) -> dict[str, Any]:
        """Change nothing, or one or two members."""
        value = dict(value)
        for _ in range(self.random.choice((0, 0, 1, 1, 1, 2))):
            name = self.random.choice([*value, "extra"])
            change = self.random.randrange(5)
            if change == 0:
                value.pop(name, None)
            elif change == 1 and isinstance(value.get(name), int):
                value[name] += self.random.choice((-300, -121, -10, -3, -2, -1, 1, 2, 3, 10, 400))
            else:
                value[name] = self.random.choice(self.VALUES)
        return value

    def spoil(self, token: str) -> str:
        """Change the text of a token now and then."""
        kind = self.random.randrange(12)
        place = self.random.randrange(len(token))
        if kind == 0:
            return token[:place] + self.random.choice("Aa0-_=./+ é\n") + token[place + 1:]
        if kind == 1:
            return token[:place]
        if kind == 2:
            return token[:place] + token[place + 1:]
        return token

    def token_text(self, claims: dict[str, Any], header: dict[str, Any], key: Any) -> str:
        head, body = (jws._encode_json(part) for part in (header, claims))
        return self.spoil(f"{head}.{body}.{jws.encode(key.sign(f'{head}.{body}'.encode()))}")

    def request(self, now: int) -> dict[str, Any]:
        """Return one request that is good, or wrong in some way."""
        who, signer = (
            self.random.choices((AMF, SMF, AMF_2), (6, 1, 1))[0] for _ in range(2)
        )
        plmn = {"mcc": "001", "mnc": "01"}
        claims = {
            "iss": NRF.instance_id, "sub": who.instance_id, "scope": SDM, "iat": now,
            "aud": self.random.choice(("UDM", [UDM.instance_id])), "exp": now + 120,
            "consumerPlmnId": plmn, "producerPlmnId": plmn,
            "producerSnssaiList": [{"sst": 1, "sd": "0000a1"}],
        }
        token = self.token_text(
            self.alter(claims), self.alter({"alg": "ES256", "typ": "JWT", "kid": "nrf-key"})
            if self.random.random() < 0.2 else {"alg": "ES256", "kid": "nrf-key"},
            self.nrf_key if self.random.random() < 0.95 else self.holders[AMF.instance_id].key,
        )
        proof = None
        if self.random.random() < 0.6:
            holder = self.holders[signer.instance_id]
            der = serialization.Encoding.DER
            certificate = services.x509.load_pem_x509_certificate(holder.certificate)
            header = {"alg": "ES256", "x5c": [
                base64.b64encode(certificate.public_bytes(der)).decode()
            ]}
            claims = {
                "sub": signer.instance_id, "iat": now, "exp": now + 5, "aud": ["NRF", "UDM"],
            }
            if self.random.random() < 0.15:
                header = self.alter(header)
            proof = self.token_text(self.alter(claims), header, holder.key)
        caller = SCP if (proof is None) == (self.random.random() < 0.1) else who
        return {
            "id": caller.instance_id, "type": caller.nf_type, "plmn": caller.plmn,
            "token": token if self.random.random() < 0.98 else "", "proof": proof,
            "service": self.random.choices((SDM, UECM, "other"), (8, 1, 1))[0],
            "slice": self.random.choices(("1-0000a1", "1"), (9, 1))[0], "now": now,
        }

    def native(self, items: list[dict[str, Any]]) -> list[str]:
        """Return the reasons of the C++ version."""
        settings = self.settings(UDM, "producer", self.producer_settings(), 0)
        path = self.folder / "check.json"
        path.write_text(json.dumps(settings))
        result = subprocess.run(
            [str(PROGRAM), str(path), "--check"], capture_output=True, text=True,
            input="".join(json.dumps(item) + "\n" for item in items),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        reasons = result.stdout.splitlines()
        self.assertEqual(len(reasons), len(items))
        return reasons

    def reference(self, item: dict[str, Any]) -> str:
        """Return the reason of the Python version."""
        producer = LabProducer(
            UDM_PROFILE, NRF.instance_id, {self.nrf_key.kid: self.nrf_key.public}, self.log,
            callers=self.callers("UDM"), clock=lambda: item["now"],
        )
        for instance_id in item.get("isolated", ()):
            producer.isolation_changed(instance_id, True)
        try:
            producer.handle(
                services.NfIdentity(item["id"], item["type"], item["plmn"]), item["token"],
                item["service"], item["slice"], proof=item["proof"],
            )
        except SbaError as error:
            return str(error)
        return "policy_allow"

    def good(self, who: Any = AMF, *, certificate: bytes | None = None, key: Any = None,
             header: dict[str, Any] | None = None, tail: bytes = b"", **more: Any) -> dict[str, Any]:
        """Return a request with a valid token. A certificate (DER) sends it through the proxy."""
        now = int(time.time())
        mcc, mnc = who.plmn.split("-")
        claims = {
            "iss": NRF.instance_id, "sub": who.instance_id, "scope": f"{SDM} {UECM}",
            "iat": now, "exp": now + 120, "aud": "UDM",
            "consumerPlmnId": {"mcc": mcc, "mnc": mnc},
            "producerPlmnId": {"mcc": "001", "mnc": "01"},
            "producerSnssaiList": [{"sst": 1, "sd": "0000a1"}],
        }

        def sign(header: dict[str, Any], claims: dict[str, Any], key: Any) -> str:
            text = ".".join(jws._encode_json(part) for part in (header, claims))
            return f"{text}.{jws.encode(key.sign(text.encode()) + tail)}"

        proof, caller = None, who
        if certificate is not None:
            caller = SCP
            proof = sign(
                {"alg": "ES256", "x5c": [base64.b64encode(certificate).decode()]},
                {"sub": who.instance_id, "iat": now, "exp": now + 5, "aud": ["UDM"]}, key,
            )
        return {
            "id": caller.instance_id, "type": caller.nf_type, "plmn": caller.plmn,
            "token": sign({"alg": "ES256", "kid": "nrf-key", **(header or {})}, claims,
                          self.nrf_key),
            "proof": proof, "service": SDM, "slice": "1-0000a1", "now": now, **more,
        }

    def certificate(self, public: bytes, **changes: Any) -> bytes:
        """Return a certificate for the AMF as DER, with one thing changed."""
        x509, now = services.x509, datetime.now(timezone.utc)
        authority = changes.get("authority", self.authority)
        names = [
            x509.UniformResourceIdentifier(f"urn:uuid:{AMF.instance_id}"),
            x509.DNSName("a.amf.5gc.mnc001.mcc001.3gppnetwork.org"), *changes.get("names", ()),
        ]
        usage = dict.fromkeys((
            "digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
            "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only",
        ), False) | {"digital_signature": True} | changes.get("usage", {})
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([])).serial_number(x509.random_serial_number())
            .issuer_name(changes.get("issuer") or x509.load_pem_x509_certificate(
                authority.certificate_pem).subject)
            .public_key(serialization.load_pem_public_key(public))  # type: ignore[arg-type]
            .not_valid_before(now + timedelta(hours=changes.get("start", -1)))
            .not_valid_after(now + timedelta(hours=changes.get("end", 1)))
            .add_extension(x509.SubjectAlternativeName(names), critical=True)
            .add_extension(x509.UnrecognizedExtension(
                services.nf_certificates.NF_TYPES, b"\x30\x05\x16\x03AMF"), critical=False)
        )
        if changes.get("has_usage", True):
            builder = builder.add_extension(x509.KeyUsage(**usage), critical=True)
        if "unknown" in changes:
            builder = builder.add_extension(x509.UnrecognizedExtension(
                x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x05\x00"
            ), critical=changes["unknown"])
        return builder.sign(authority._key, hashes.SHA256()).public_bytes(
            serialization.Encoding.DER
        )

    def expect_reasons(self, cases: list[tuple[str, dict[str, Any], str]]) -> None:
        """Check the reason of both versions."""
        reasons = self.native([item for _, item, _ in cases])
        for (label, item, wanted), reason in zip(cases, reasons):
            with self.subTest(label):
                self.assertEqual((reason, self.reference(item)), (wanted, wanted))

    def test_certificates_in_proofs(self) -> None:
        private, public = services.new_key()
        key, x509 = services.jws.Es256Key(private, "own"), services.x509
        other = "urn:uuid:" + AMF_2.instance_id
        forged, bad = "proof_not_authentic", "certificate_not_for_a_function"
        table: list[tuple[str, dict[str, Any], str]] = [
            ("good", {}, "policy_allow"),
            ("unknown extension", {"unknown": False}, "policy_allow"),
            ("unknown critical extension", {"unknown": True}, forged),
            ("not valid yet", {"start": 0.5}, "proof_certificate_expired"),
            ("expired", {"start": -2, "end": -1}, "proof_certificate_expired"),
            ("no key usage", {"has_usage": False}, forged),
            ("not for signing", {"usage": {"digital_signature": False, "key_encipherment": True}},
             "proof_certificate_not_for_signing"),
            ("for certificates", {"usage": {"key_cert_sign": True}},
             "proof_certificate_not_for_signing"),
            ("two functions", {"names": [x509.UniformResourceIdentifier(other)]}, bad),
            ("two networks", {"names": [
                x509.DNSName("a.amf.5gc.mnc002.mcc002.3gppnetwork.org")]}, bad),
            ("authority with the same name", {"authority": LabCertificateAuthority()}, forged),
            ("another issuer name", {"issuer": x509.Name([x509.NameAttribute(
                x509.NameOID.COMMON_NAME, "x")])}, forged),
        ]
        cases = [
            (label, self.good(certificate=self.certificate(public, **changes), key=key), wanted)
            for label, changes, wanted in table
        ]
        good = self.certificate(public)
        cases.append(("extra bytes", self.good(certificate=good + b"\0", key=key), forged))
        cases.append(("another key", self.good(certificate=good, key=self.nrf_key), forged))
        self.expect_reasons(cases)

        # The same good certificate with different revocation lists
        pem = x509.load_der_x509_certificate(good).public_bytes(serialization.Encoding.PEM)
        invalid = "proof_revocation_list_not_valid"
        for label, revoked, wanted in (
            ("list of a stranger", LabCertificateAuthority().revocation_list(), invalid),
            ("old list", self.authority.revocation_list(timedelta(seconds=-4)), invalid),
            ("revoked", self.authority.revoke(pem), "proof_certificate_revoked"),
        ):
            self.revoked.write_bytes(revoked)
            self.expect_reasons([(label, self.good(certificate=good, key=key), wanted)])

    def test_who_asks_and_how_the_token_is_written(self) -> None:
        private, public = services.new_key()
        key = services.jws.Es256Key(private, "own")
        behind = {"certificate": self.certificate(public), "key": key}
        pcf = services.NfIdentity("00000009-0000-4000-8000-000000000000", "PCF", "001-01")
        abroad = services.NfIdentity(AMF.instance_id, "AMF", "002-02")
        isolated, wrong = "function_isolated", "token_not_authentic"
        self.expect_reasons([
            ("good", self.good(), "policy_allow"),
            ("type that is not listed", self.good(pcf), "consumer_type_not_allowed"),
            ("type for another service", self.good(SMF, service=UECM),
             "consumer_type_not_allowed"),
            ("another network", self.good(abroad), "consumer_type_not_allowed"),
            ("isolated", self.good(isolated=[AMF.instance_id]), isolated),
            ("another one is isolated", self.good(isolated=[AMF_2.instance_id]), "policy_allow"),
            ("isolated behind the proxy", self.good(**behind, isolated=[AMF.instance_id]),
             isolated),
            ("isolated proxy", self.good(**behind, isolated=[SCP.instance_id]), isolated),
            ("key in the header", self.good(header={"jwk": {}}), wrong),
            ("unknown critical parameter", self.good(header={"crit": ["x"], "x": 1}), wrong),
            ("longer signature", self.good(tail=b"x"), wrong),
        ])

    def test_a_clock_that_goes_back_does_not_revive_a_token(self) -> None:
        item = self.good()
        late = {**item, "now": item["now"] + 121}
        self.assertEqual(
            self.native([item, late, item]), ["policy_allow", "token_expired", "token_expired"]
        )

    def test_thousands_of_altered_requests(self) -> None:
        now = int(time.time())
        items = [self.request(now) for _ in range(4_000)]
        reasons = self.native(items)
        wanted = [self.reference(item) for item in items]
        different = [
            (python, native, item)
            for python, native, item in zip(wanted, reasons, items) if python != native
        ]
        self.assertEqual(different[:3], [], f"{len(different)} differ")
        # The comparison only means something if the requests reach the different checks
        self.assertGreater(len(set(wanted)), 18, sorted(set(wanted)))
        self.assertGreater(wanted.count("policy_allow"), 200)


class ProxyOnlyTests(TestCase):
    """Without a network: the program refuses to run without its settings."""

    def test_wrong_usage(self) -> None:
        for arguments in ([], ["/missing.json"], ["a", "b", "c"]):
            result = subprocess.run([str(PROGRAM), *arguments], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("sba-native: ", result.stderr)
