#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Run the attacks on the Python services against the C++ proxy and producer too.
"""

import base64
import dataclasses
import importlib.util
import json
import re
import os
import random
import signal
import subprocess
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import SkipTest, TestCase

ROOT = Path(__file__).resolve().parents[2]
PROGRAM = Path(os.environ.get("SBA_NATIVE", ROOT / "native/build/sba-native"))
THREADS = int(os.environ.get("SBA_THREADS", "1"))
if not PROGRAM.exists():
    raise SkipTest("requires the C++ programs, see native/README.md")
if not all(importlib.util.find_spec(name) for name in ("cryptography", "h2")):
    raise SkipTest("requires the sba extra")

import h2.events  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from security_hub.clearance.certificates import LabCertificateAuthority  # noqa: E402
from security_hub.hub import (  # noqa: E402
    LabNrf,
    LabProducer,
    LabScp,
    SbaError,
    SubscriberPolicy,
    SubscriberRegister,
    verify_audit_log,
    NfProfile,
)
from security_hub.hub.audit.audit_log import AuditLog  # noqa: E402
from security_hub.hub.network_functions import jws, sba_service, udm_service  # noqa: E402
from security_hub.hub.network_functions.sba import slice_claim  # noqa: E402

from tests.hub.network_functions import test_sba_service as services  # noqa: E402
from tests.hub.network_functions import test_subscribers as subscribers  # noqa: E402
from tests.hub.network_functions.test_sba_service import (  # noqa: E402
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
            raise AssertionError(f"exit status {code}: {self.errors.read_text()[-12000:]}")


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
            "listen": {"port": port}, role: value, "threads": THREADS, **self.more,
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
            "contents": services.CONTENTS,
            "subscribers": dataclasses.asdict(self.policy),
        }

    def run_program(self, settings: dict[str, Any]) -> Program:
        program = Program(settings, self.folder)
        self.addCleanup(program.close)
        return program

    def start_producer(self, port: int = 0) -> None:
        self.udm_server = self.run_program(
            self.settings(UDM, "producer", self.producer_settings(), port)
        )

    def nrf_settings(self) -> dict[str, Any]:
        key, secret = self.folder / "nrf.key", self.folder / "audit.key"
        key.write_bytes(self.nrf_pem)
        secret.write_bytes(b"k" * 32)
        return {
            "hub_id": HUB.instance_id, "key": str(key), "kid": self.nrf_key.kid,
            "profiles": [{
                "id": item.identity.instance_id, "type": item.identity.nf_type,
                "slices": sorted(item.slices),
                "services": {name: sorted(types) for name, types in item.services.items()},
                **({"address": asdict(item.address)} if item.address else {}),
            } for item in services.PROFILES],
            "proxies": [SCP.instance_id], "isolations": str(self.folder / "isolated.txt"),
            "receivers": [
                {"host": "127.0.0.1", "port": self.udm_server.port, "id": UDM.instance_id}
            ],
            "audit": {"path": str(self.nrf_log()), "key": str(secret)},
        }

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
        # Two for each of the two subscribers of the setup, and the two requests
        self.assertEqual(verify_audit_log(self.producer_log(), b"k" * 32)[0], 6)
        records = [json.loads(line) for line in self.producer_log().read_text().splitlines()][4:]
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
            ("producer", good, {"idle_ms": 1.5}), ("producer", good, {"listen": {"port": "1"}}),
            *(("producer", {**good, "subscribers": {name: value}}, {})
              for name in ("confirmation_s", "sessions_per_period", "period_s", "maximum", "other")
              for value in (0, -1, 1.5, True, "5", 2**40)),
            ("proxy", {**proxy, "rate": {"per_second": 0, "burst": 1}}, {}),
            ("proxy", {**proxy, "hub_id": ""}, {}),
            ("proxy", proxy, {"listen": {"host": "localhost"}}),
        ]):
            with self.subTest(role=role, value=value, more=more):
                with self.assertRaisesRegex(RuntimeError, "sba-native: "):
                    start(role, value, **more)


class NativeNrfTestCase(NativeTestCase):
    """The UDM, the proxy, and the NRF are all C++ programs."""

    def start_nrf(self, port: int = 0) -> None:
        self.nrf_server = self.run_program(self.settings(NRF, "nrf", self.nrf_settings(), port))

    def nrf_log(self) -> Path:
        return self.folder / "native-nrf-audit.jsonl"


class SubscriberTests(NativeTestCase, subscribers.SubscriberTests):
    """The rules about subscribers, in C++."""


class NrfTests(NativeNrfTestCase, services.NrfTests):
    """Every test of the Python NRF, and what is special here."""

    def test_the_whole_core_in_cpp_isolates_a_function(self) -> None:
        token = self.token()
        self.assertEqual(self.get(AMF, token).status, 200)
        self.hub.isolate(AMF.instance_id, "alice")
        self.until("function_isolated", lambda: self.get(AMF, token))
        self.expect(self.register(AMF), 403)
        self.hub.release(AMF.instance_id, "alice")
        self.until("subscriber_not_served", lambda: self.get(AMF, token))
        self.assertEqual(self.register(AMF).status, 201)
        self.attach(AMF)
        self.assertEqual(self.get(AMF, self.token()).status, 200)
        self.assertGreater(verify_audit_log(self.nrf_log(), b"k" * 32)[0], 10)

    def until(self, reason: str, call: Any) -> None:
        """A notice travels on its own, so its effect comes a moment later."""
        for _ in range(200):
            call()
            if self.last_reason() == reason:
                return
            time.sleep(0.02)
        self.fail(f"the producer never said {reason}")

    def test_a_receiver_that_is_away_gets_the_newest_state_later(self) -> None:
        token, port = self.token(), self.udm_server.port
        self.udm_server.close()
        self.hub.isolate(AMF.instance_id, "alice")
        self.hub.release(AMF.instance_id, "alice")
        self.hub.isolate(AMF.instance_id, "alice")
        self.start_producer(port)
        self.until("function_isolated", lambda: self.get(AMF, token))

    # This NRF sends its notices itself, so the test of the Python proxy applies here too
    test_a_change_during_a_notice_is_not_lost = (
        services.ProxyTests.test_a_change_during_a_notice_is_not_lost)

    def test_a_python_producer_accepts_the_tokens(self) -> None:
        self.udm_server.close()
        services.NetworkTestCase.start_producer(self)
        reasons = []
        for who in (AMF, SMF):
            self.get(who, self.token(who))
            reasons.append(json.loads((self.folder / "audit.jsonl").read_text().splitlines()[-1])["reason"])
        self.assertEqual(reasons, ["subscriber_not_served"] * 2)  # So the tokens were good

    def test_a_damaged_list_of_isolations_stops_the_program(self) -> None:
        """Starting without it would connect an isolated function again."""
        self.nrf_server.close()
        path = self.folder / "isolated.txt"
        good = AMF.instance_id
        for text in ("x\n", good, f"{good}\n{good}\n", f"{good}\n\n", f"{good} \n", good.upper().replace("0", "A") + "\n"):
            path.write_text(text)
            with self.subTest(text=text), self.assertRaisesRegex(RuntimeError, "isolations is damaged"):
                self.start_nrf()
        path.unlink()
        path.mkdir()
        with self.assertRaises(RuntimeError):
            self.start_nrf()

    def test_an_isolation_holds_when_it_cannot_be_saved(self) -> None:
        token = self.token()
        blocker = self.folder / "isolated.txt.tmp"
        blocker.mkdir()
        with self.assertRaises(OSError):
            self.hub.isolate(AMF.instance_id, "alice")
        self.assertEqual(json.loads(self.ask().body), {"error": "unauthorized_client"})
        self.until("function_isolated", lambda: self.get(AMF, token))
        with self.assertRaises(OSError):  # Forgetting it must not work halfway either
            self.hub.release(AMF.instance_id, "alice")
        self.expect(self.register(AMF), 403)
        blocker.rmdir()
        self.hub.isolate(AMF.instance_id, "alice")  # The second attempt saves it
        self.assertEqual((self.folder / "isolated.txt").read_text(), AMF.instance_id + "\n")

    def test_wrong_settings_are_refused(self) -> None:
        good = {**self.nrf_settings(), "audit": {
            "path": str(self.folder / "x"), "key": str(self.folder / "audit.key")}}
        first = good["profiles"][0]
        p384 = self.folder / "p384.key"
        p384.write_bytes(ec.generate_private_key(ec.SECP384R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        locked = self.folder / "locked.key"
        locked.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"x")))
        for changes in list[Any]([
            {"hub_id": "x"}, {"key": "/missing"}, {"key": str(self.folder / "ca.pem")}, {"key": str(p384)},
            {"key": str(locked)}, {"kid": ""}, {"kid": 5}, {"profiles": {}}, {"profiles": [first, first]},
            {"profiles": [{**first, "id": "x"}]}, {"profiles": [{**first, "slices": []}]},
            {"profiles": [{**first, "slices": ["256"]}]}, {"profiles": [{**first, "slices": "1"}]},
            {"profiles": [{**first, "type": ""}]}, {"profiles": [{**first, "roaming": []}]},
            {"profiles": [{**first, "services": {"a b": ["AMF"]}}]},
            *({"profiles": [{**first, "services": {"a": ["AMF"]}, "address": wrong}]} for wrong in (
                5, {}, {"host": "udm.example"}, {"host": "udm.example", "port": 0},
                {"host": "udm.example", "port": 65536}, {"host": "UDM", "port": 1},
                {"host": "-udm", "port": 1}, {"host": "udm/x", "port": 1}, {"host": "", "port": 1},
                {"host": "udm", "port": 1, "versions": {"b": "1.0.0"}},
                {"host": "udm", "port": 1, "versions": {"a": "v1"}},
                {"host": "udm", "port": 1, "versions": {"a": "0.1.0"}},
                {"host": "udm", "port": 1, "versions": {"a": "1.0"}}, {"host": "udm", "port": 1, "x": 1},
            )),
            {"profiles": [{**first, "services": {"a": "AMF"}}]}, {"proxies": ["x"]},
            {"token_lifetime_s": 0}, {"token_lifetime_s": 1.5}, {"token_lifetime_s": True},
            {"token_lifetime_s": 2**40}, {"maximum_automatic": -1}, {"receivers": {}},
            {"receivers": [{"host": "127.0.0.1", "port": 1, "id": "x"}]}, {"receivers": [{"port": 1}]},
            {"isolations": "/missing/x"}, {"audit": {}}, {"extra": 1},
        ]):
            with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, "sba-native: "):
                Program(self.settings(NRF, "nrf", {**good, **changes}, 0), self.folder)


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

    def test_stopping_with_open_requests(self) -> None:
        """The program must not touch what is already gone. ``close`` checks its exit status."""
        self.scp_server.close()
        release, arrived = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def silent(*_: Any) -> Any:
            arrived.set()
            release.wait(5)
            return services.Response(200)

        self.udm_server = self.serve(UDM, silent)
        self.start_proxy()
        link, state = self.raw(AMF, self.scp_server.port)
        for _ in range(3):
            state.send_headers(state.get_next_available_stream_id(), [
                (":method", "GET"), (":scheme", "https"), (":authority", "x"), (":path", "/x"),
                (TARGET, services.ROOT),
            ], end_stream=True)
        link.sendall(state.data_to_send())
        self.assertTrue(arrived.wait(5))
        self.scp_server.close()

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
        """It still answers. After a restart it serves nobody, which is an answer too."""
        self.assertIn(self.get(SMF, self.token(SMF)).status, (200, 403))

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
        self.links[AMF, self.udm_server.port].close()
        self.udm_server.close()  # So that only the connections of this test count
        self.start_producer()
        links = [self.raw(AMF, self.udm_server.port) for _ in range(16)]
        for link, state in links:  # Wait until each one is counted
            ready = False
            while not ready:
                data = link.recv(65_536)
                self.assertTrue(data, "a connection was refused too early")
                ready = any(
                    isinstance(event, h2.events.RemoteSettingsChanged)
                    for event in state.receive_data(data)
                )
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
        reasons = [json.loads(line) for line in result.stdout.splitlines()]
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


class SameAnswerTests(NativeTestCase):
    """Both versions get the same requests in the same order, and must answer the same.

    This covers the paths, forms, and bodies, and what an earlier request has changed.
    """

    policy = SubscriberPolicy(confirmation_s=20, sessions_per_period=2, period_s=60, maximum=4)

    def setUp(self) -> None:
        super().setUp()
        self.random = random.Random(20261231)
        self.now = float(int(time.time()))

    def native(self, role: str, who: Any, value: dict[str, Any], items: list[Any]) -> list[Any]:
        path = self.folder / "check.json"
        log = self.folder / "check-audit.jsonl"
        value = {**value, "audit": {"path": str(log), "key": str(self.folder / "audit.key")}}
        path.write_text(json.dumps(self.settings(who, role, value, 0)))
        result = subprocess.run(
            [str(PROGRAM), str(path), "--check"], capture_output=True, text=True,
            input="".join(json.dumps(item) + "\n" for item in items),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def item(self, who: Any, method: str, path: str, headers: dict[str, str], body: str) -> Any:
        return {
            "id": who.instance_id, "type": who.nf_type, "plmn": who.plmn, "method": method,
            "path": path, "headers": headers, "body": body, "now": self.now,
        }

    def spoil(self, text: str) -> str:
        """Change one character, or repeat, drop, or cut something."""
        if not text:
            return self.random.choice("{x")
        place = self.random.randrange(len(text))
        return self.random.choice((
            text[:place], text[:place] + text[place + 1:],
            text[:place] + self.random.choice('/?&=%#.{}[]":,-0aZ \t') + text[place:],
            text + self.random.choice(("&x", "/", "?", "&a=b", " ")), text.upper(),
        ))

    def alter(self, value: dict[str, Any]) -> dict[str, Any]:
        value = dict(value)
        name = self.random.choice([*value, "extra"])
        if self.random.random() < 0.3:
            value.pop(name, None)
        else:
            value[name] = self.random.choice(SameDecisionTests.VALUES)
        return value

    def compare(self, items: list[Any], handle: Any, native: list[Any], log: AuditLog) -> list[int]:
        """Return the statuses, after every answer and every audit record was the same."""
        def content(status: int, text: str) -> Any:
            value = json.loads(text) if text else None
            if status == 200 and isinstance(value, dict) and "access_token" in value:
                token = value.pop("access_token")
                claims = jws.verify(token, {self.nrf_key.kid: self.nrf_key.public})
                return value, jws.read(token)[0], claims
            return value

        self.assertEqual(len(native), len(items))
        statuses = []
        for item, other in zip(items, native):
            self.clock = item["now"]
            answer = handle(
                services.NfIdentity(item["id"], item["type"], item["plmn"]), services.Request(
                    item["method"], item["path"], item["headers"], item["body"].encode()),
            )
            mine = answer.status, dict(answer.headers), content(answer.status, answer.body.decode())
            theirs = other["status"], other["headers"], content(other["status"], other["body"])
            self.assertEqual(mine, theirs, item)
            statuses.append(answer.status)
        fields = "event", "subject", "target", "outcome", "reason"
        records = [
            [tuple(json.loads(line)[name] for name in fields) for line in path.read_text().splitlines()]
            for path in (self.folder / "same.jsonl", self.folder / "check-audit.jsonl")
        ]
        for mine, theirs in zip(*records):  # One by one, because a list of all is slow to compare
            self.assertEqual(mine, theirs)
        self.assertEqual(len(records[0]), len(records[1]))
        self.reasons = {record[4] for record in records[0]}
        self.assertEqual(log.count, len(records[0]))
        return statuses

    def udm_request(self, steps: tuple[int, ...]) -> Any:
        """Return a random request. ``steps`` says how much time may pass before it."""
        choose = self.random.choice
        self.now += choose(steps)
        supi = f"imsi-00101000000000{self.random.randrange(6)}"
        kind = choose(("confirm", "confirm", "claim", "claim", "claim", "purge", "read", "read", "read", "read", "read", "read"))
        if self.random.random() < 0.02:
            kind = "notice"
        body: Any = None
        content = "application/json"
        if kind == "notice":
            name = choose((AMF, AMF_2)).instance_id
            return self.item(choose((NRF, NRF, NRF, AMF)), "POST", "/lab-callback/v1/nf-status", {}, json.dumps({
                "event": choose(("NF_REGISTERED", "NF_DEREGISTERED", "x")),
                "nfInstanceUri": f"/nnrf-nfm/v1/nf-instances/{name}",
            }))
        if kind == "confirm":
            who = services.AUSF if self.random.random() < 0.9 else choose((AMF, SMF))
            method, path = "POST", f"/nudm-ueau/v1/{supi}/auth-events"
            moment = datetime.fromtimestamp(self.now + choose((0, 0, 0, 0, 1.5, 3, -5, -25)), timezone.utc)
            body = {
                "nfInstanceId": who.instance_id, "success": self.random.random() < 0.9,
                "authType": "5G_AKA", "servingNetworkName": services.NETWORK,
                "timeStamp": choose((
                    moment.isoformat(timespec="milliseconds"),
                    moment.astimezone(timezone(timedelta(hours=-5, minutes=-30))).isoformat(),
                    moment.isoformat().replace("+00:00", "Z"),
                )),
            }
        elif kind in ("claim", "purge"):
            who = choose((AMF, AMF, AMF_2, SMF))
            access = choose(("amf-3gpp-access", "amf-3gpp-access", "amf-non-3gpp-access"))
            path = f"/nudm-uecm/v1/{supi}/registrations/{access}"
            name = services.guami(who if self.random.random() < 0.95 else AMF)
            if kind == "purge":
                method, content = "PATCH", "application/merge-patch+json"
                body = {"guami": name, "purgeFlag": True}
            else:
                method = "PUT"
                body = {
                    "amfInstanceId": who.instance_id, "guami": name, "ratType": "NR",
                    "deregCallbackUri": "https://x", "imsVoPs": "x",
                }
        else:
            who, method = choose((AMF, AMF_2, SMF, SMF)), "GET"
            data = choose(("sm-data",) if who == SMF else ("am-data", "am-data", "nssai", "smf-select-data"))
            if self.random.random() < 0.05:
                data = choose(("am-data", "sm-data", "x"))
            path = f"/nudm-sdm/v2/{supi}/{data}" + (services.QUERY if data == "sm-data" else "")
        if body is not None and self.random.random() < 0.1:
            body = self.alter(body)
        text = "" if body is None else json.dumps(body)
        if self.random.random() < 0.04:
            text = self.spoil(text)
        if self.random.random() < 0.04:
            path = self.spoil(path)
        if self.random.random() < 0.03:
            method = choose(("GET", "PUT", "POST", "PATCH", "DELETE"))
        if self.random.random() < 0.03:
            content = choose(("text/plain", " Application/JSON ; charset=utf-8", "", "application/json2"))
        plmn = {"mcc": "001", "mnc": "01"}
        claims = {
            "iss": NRF.instance_id, "sub": who.instance_id, "scope": f"{SDM} {UECM} {services.UEAU}",
            "iat": int(self.now), "exp": int(self.now) + 120, "aud": "UDM", "consumerPlmnId": plmn,
            "producerPlmnId": plmn, "producerSnssaiList": [{"sst": 1, "sd": "0000a1"}],
        }
        if self.random.random() < 0.05:
            claims = self.alter(claims)
        headers = {"authorization": f"Bearer {jws.sign(claims, self.nrf_key)}", "content-type": content}
        return self.item(who, method, path, headers, text)

    def test_the_udm(self) -> None:
        self.compare_udm(UDM_PROFILE, (0, 0, 0, 1, 3, 15))
        # The comparison only means something if the requests reach the different rules
        self.assertLessEqual({200, 201, 204, 400, 403, 404, 405, 415, 429}, set(self.statuses))
        self.assertLessEqual({
            "policy_allow", "subscriber_not_served", "reauthentication_required", "event_too_old",
            "event_time_not_valid", "not_the_registered_amf", "too_many_subscribers", "data_not_allowed",
            "no_room_for_subscribers", "function_isolated", "consumer_type_not_allowed",
            "registration_of_another_function",
        }, self.reasons)
        self.assertGreater(self.statuses.count(200) + self.statuses.count(201), 500)

    def test_the_rules_for_subscribers_do_not_need_the_profile(self) -> None:
        """The profile allows every type here, so only the rules for subscribers are left.

        Little time passes, so that authentications repeat while an earlier one still counts.
        """
        types = frozenset({"AMF", "SMF", "AUSF"})
        self.compare_udm(
            NfProfile(UDM, UDM_PROFILE.slices, dict.fromkeys(UDM_PROFILE.services, types)),
            (0, 0, 0, 0, 0, 0, 0, 1),
        )
        self.assertLessEqual({
            "policy_allow", "consumer_type_not_allowed", "no_room_for_subscribers",
            "reauthentication_required", "data_not_allowed",
        }, self.reasons)

    def compare_udm(self, profile: NfProfile, steps: tuple[int, ...]) -> None:
        """Send the same random requests to both versions of a UDM with this profile."""
        items = [self.udm_request(steps) for _ in range(4_000)]
        settings = self.producer_settings()
        settings["services"] = {name: sorted(types) for name, types in profile.services.items()}
        native = self.native("producer", UDM, settings, items)
        log = AuditLog(self.folder / "same.jsonl", b"k" * 32)
        producer = LabProducer(
            profile, NRF.instance_id, {self.nrf_key.kid: self.nrf_key.public}, log,
            callers=self.callers("UDM"), clock=lambda: self.clock,
        )
        service = udm_service.UdmService(
            producer, NRF.instance_id, SubscriberRegister(self.policy), services.CONTENTS)
        self.statuses = self.compare(items, service.handle, native, log)

    def nrf_request(self) -> Any:
        choose = self.random.choice
        known = (AMF, AMF_2, SMF, UDM, SCP, services.AUSF)
        who = choose((*known, AMF, AMF, HUB))
        kind = choose(("token",) * 6 + ("find", "find", "register", "register", "leave", "isolate", "release"))
        method, headers, text = "GET", {}, ""
        if kind in ("isolate", "release"):
            method = "PUT" if kind == "isolate" else "DELETE"
            path = f"/lab-isolation/v1/functions/{choose((*known, HUB)).instance_id}"
            path += choose(("", "", "?operator=true", "?x"))
            who = choose((HUB, HUB, HUB, AMF))
        elif kind in ("register", "leave"):
            method = "PUT" if kind == "register" else "DELETE"
            path = f"/nnrf-nfm/v1/nf-instances/{who.instance_id}"
            body = {"nfInstanceId": who.instance_id, "nfType": who.nf_type, "nfStatus": "REGISTERED"}
            text = json.dumps(self.alter(body) if self.random.random() < 0.1 else body)
        elif kind == "find":
            path = "/nnrf-disc/v1/nf-instances?" + sba_service.urlencode({
                "target-nf-type": choose(("UDM", "UDM", "AMF", "")), "service-names": choose((SDM, UECM)),
                "requester-nf-type": who.nf_type if self.random.random() < 0.95 else "PCF",
                "snssais": choose((services.SNSSAI, f"[{services.SNSSAI}]", '{"sst":2}')),
            })
        else:
            more = choose(({}, {}, {}, {"targetNfInstanceId": choose(known).instance_id}, {"nfType": "x"},
                           {"requesterPlmn": '{"mcc":"001","mnc":"01"}'}, {"targetPlmn": '{"mcc":"002","mnc":"02"}'}))
            method, path, headers, data = sba_service.token_request(
                who, choose(("UDM", "UDM", "UDM", "AMF")),
                choose((SDM, SDM, UECM, f"{SDM} {UECM}", services.UEAU)),
                choose(("1-0000a1", "1-0000a1", "1-0000a1", "2")), **more)
            text = data.decode()
            if self.random.random() < 0.2:  # The slice is optional
                text = re.sub("&targetSnssaiList=[^&]*", "", text)
            if self.random.random() < 0.1:  # A token for the NRF's own services
                text = re.sub("scope=[^&]*", "scope=" + choose(("nnrf-disc", "nnrf-nfm+nnrf-disc")),
                              text.replace("targetNfType=UDM", "targetNfType=NRF"))
            if self.random.random() < 0.3:
                headers = {**headers, services.PROOF: self.proof(who, "NRF", clock=lambda: self.now)}
                who = choose((SCP, SCP, SCP, who))
        if self.random.random() < 0.05:
            text = self.spoil(text)
        if self.random.random() < 0.04:
            path = self.spoil(path)
        if self.random.random() < 0.05:  # A certificate with a known id, but another type
            who = services.NfIdentity(who.instance_id, choose(("AMF", "SMF", "UDM")), who.plmn)
        if self.random.random() < 0.02:
            method = choose(("GET", "PUT", "POST", "DELETE"))
        return self.item(who, method, path, headers, text)

    def test_the_nrf(self) -> None:
        # Not every function serves every slice, so that each side of a request can lack one
        slices = {AMF: {"1-0000a1", "2"}, AMF_2: {"2"}, services.AUSF: {"1-0000a1", "2"}}
        profiles = [
            NfProfile(item.identity, frozenset(slices.get(item.identity, item.slices)), item.services,
                      address=item.address)
            for item in services.PROFILES
        ]
        settings = {**self.nrf_settings(), "maximum_automatic": 2}
        for item, profile in zip(settings["profiles"], profiles):
            item["slices"] = sorted(profile.slices)
        items = [self.nrf_request() for _ in range(3_000)]
        native = self.native("nrf", NRF, settings, items)
        log = AuditLog(self.folder / "same.jsonl", b"k" * 32)
        nrf = LabNrf(
            NRF, self.nrf_key, log, profiles, callers=self.callers("NRF"),
            maximum_automatic=2, clock=lambda: self.clock,
        )
        statuses = self.compare(items, sba_service.NrfService(nrf, HUB.instance_id).handle, native, log)
        self.assertLessEqual({200, 201, 204, 400, 403, 404, 405}, set(statuses))
        self.assertLessEqual({
            "policy_allow", "function_isolated", "function_not_registered", "function_not_enrolled",
            "no_authorized_producer", "claims_do_not_match_certificate", "not_the_hub",
            "limit_for_automatic_isolation", "proof_missing", "proxy_not_trusted", "no_roaming_partner",
            "slice_not_allowed",
        }, self.reasons)


    def test_the_slices_in_a_token(self) -> None:
        """Two producers of one type serve different slices, and no consumer serves them all."""
        second = services.NfIdentity(f"{UDM.instance_id[:-1]}f", "UDM", UDM.plmn)
        self.assertNotEqual(second, UDM)
        offers = next(item for item in services.PROFILES if item.identity == UDM).services
        profiles = [
            NfProfile(AMF, frozenset({"1-0000a1", "2"})), NfProfile(AMF_2, frozenset({"2", "3"})),
            NfProfile(UDM, frozenset({"1-0000a1", "3"}), offers),
            NfProfile(second, frozenset({"2", "3"}), offers),
        ]
        settings = self.nrf_settings()
        settings["profiles"] = [{
            "id": item.identity.instance_id, "type": item.identity.nf_type, "slices": sorted(item.slices),
            "services": {name: sorted(types) for name, types in item.services.items()},
        } for item in profiles]
        items = [
            self.item(who, "PUT", f"/nnrf-nfm/v1/nf-instances/{who.instance_id}", {}, json.dumps({
                "nfInstanceId": who.instance_id, "nfType": who.nf_type, "nfStatus": "REGISTERED"}))
            for who in (AMF, AMF_2, UDM, second)
        ]
        expected = []
        for who, target, slices in (
            (AMF, None, ["1-0000a1", "2"]), (AMF, UDM, ["1-0000a1"]), (AMF, second, ["2"]),
            (AMF_2, None, ["2", "3"]), (AMF_2, UDM, ["3"]), (AMF_2, second, ["2", "3"]),
        ):
            more = {"targetNfInstanceId": target.instance_id} if target else {}
            method, path, headers, data = sba_service.token_request(who, "UDM", SDM, "2", **more)
            items.append(self.item(who, method, path, headers, re.sub(
                "&targetSnssaiList=[^&]*", "", data.decode())))
            expected.append([slice_claim(item) for item in slices])
        native = self.native("nrf", NRF, settings, items)
        for answer, slices in zip(native[4:], expected):
            self.assertEqual(answer["status"], 200, answer)
            token = json.loads(answer["body"])["access_token"]
            self.assertEqual(jws.read(token)[1]["producerSnssaiList"], slices)
        log = AuditLog(self.folder / "same.jsonl", b"k" * 32)
        nrf = LabNrf(NRF, self.nrf_key, log, profiles, callers=self.callers("NRF"), clock=lambda: self.clock)
        self.compare(items, sba_service.NrfService(nrf, HUB.instance_id).handle, native, log)


class ProxyOnlyTests(TestCase):
    """Without a network: the program refuses to run without its settings."""

    def test_wrong_usage(self) -> None:
        for arguments in ([], ["/missing.json"], ["a", "b", "c"]):
            result = subprocess.run([str(PROGRAM), *arguments], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("sba-native: ", result.stderr)
