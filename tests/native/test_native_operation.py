#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The C++ programs over time: restarts, new certificates, threads, and IPv6.

The other tests ask whether a decision is right. These ask whether it stays right when the
program is stopped, when a file is damaged, or when many requests arrive at the same moment.
"""

import json
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any

from security_hub.hub import verify_audit_log

from tests.hub.network_functions import test_sba_service as services
from tests.native.test_sba_native import NativeNrfTestCase, NativeTestCase, Program
from tests.hub.network_functions.test_sba_service import AMF, AMF_2, NRF, PATH, SCP, SMF, SUPI, UDM, UECM

NOTICE = "/lab-callback/v1/nf-status"


class SavingTestCase(NativeTestCase):
    """The UDM keeps its isolations and its subscribers in files."""

    def producer_settings(self) -> dict[str, Any]:
        value = super().producer_settings()
        value["isolations"] = str(self.folder / "udm-isolated.txt")
        value["subscribers"]["file"] = str(self.subscribers)
        return value

    @property
    def subscribers(self) -> Path:
        return self.folder / "subscribers.jsonl"

    def restart(self) -> None:
        self.udm_server.close()
        self.start_producer()

    def notice(self, who: Any, isolated: bool, sender: Any = NRF) -> int:
        """Tell the UDM about a function, as the NRF does."""
        return self.link(sender).request(
            "POST", NOTICE, {"content-type": "application/json"}, json.dumps({
                "event": "NF_DEREGISTERED" if isolated else "NF_REGISTERED",
                "nfInstanceUri": f"/nnrf-nfm/v1/nf-instances/{who.instance_id}",
            }).encode()).status

    def reason(self) -> str:
        return json.loads(self.producer_log().read_text().splitlines()[-1])["reason"]


class RestartTests(SavingTestCase):
    def test_the_udm_still_knows_who_serves_whom(self) -> None:
        self.restart()
        self.assertEqual(self.get(AMF, self.token()).status, 200)
        self.assertEqual(self.get(AMF_2, self.token(AMF_2), PATH).status, 403)
        # The confirmation was used up before, so another AMF cannot use it now
        self.assertEqual(self.claim(AMF_2).status, 403)
        self.assertEqual(self.reason(), "reauthentication_required")
        self.assertEqual(self.subscribers.stat().st_mode & 0o777, 0o600)

    def test_a_subscriber_that_left_does_not_come_back(self) -> None:
        self.assertEqual(self.purge(AMF).status, 204)
        self.restart()
        self.assertEqual(self.get(AMF, self.token()).status, 403)
        self.assertEqual(self.reason(), "subscriber_not_served")
        self.assertEqual(self.claim(AMF).status, 403)  # That needs a new authentication
        self.attach(AMF)
        self.restart()
        self.assertEqual(self.get(AMF, self.token()).status, 200)

    def test_an_isolated_function_stays_out_without_the_nrf(self) -> None:
        self.assertEqual(self.notice(AMF, True), 204)
        self.restart()
        self.assertEqual(self.get(AMF, self.token()).status, 403)
        self.assertEqual(self.reason(), "function_isolated")
        self.assertEqual(self.notice(AMF, False), 204)
        self.restart()
        self.assertEqual(self.get(AMF, self.token()).status, 403)
        self.assertEqual(self.reason(), "subscriber_not_served")  # It lost its subscribers

    def test_the_limit_for_an_smf_does_not_start_again(self) -> None:
        self.udm_server.close()
        self.policy = services.SubscriberPolicy(sessions_per_period=1)
        self.start_producer()
        self.assertEqual(self.get(SMF, self.token(SMF)).status, 200)
        self.restart()
        other = services.SESSION_PATH.replace(SUPI, services.SUPI_2)
        self.assertEqual(self.get(SMF, self.token(SMF), other).status, 429)
        self.assertEqual(self.get(SMF, self.token(SMF)).status, 200)  # Counted already

    def test_half_a_line_is_left_out_but_other_damage_stops_the_program(self) -> None:
        self.udm_server.close()
        good = self.subscribers.read_text()
        self.subscribers.write_text(good + '["left","' + SUPI)
        self.start_producer()
        self.assertEqual(self.get(AMF, self.token()).status, 200)
        self.udm_server.close()
        first, *others = good.splitlines(keepends=True)
        for wrong in ("x\n" + good, first[:-3] + "\n" + "".join(others), good + "\n",
                      good + '["left","imsi-001010000000007","amf-3gpp-access"]\n',
                      good + '["other"]\n', good + "{}\n", good + '["confirmed",1,2,3,4,5]\n'):
            self.subscribers.write_text(wrong)
            with self.subTest(wrong=wrong[-60:]), self.assertRaisesRegex(RuntimeError, "damaged in line"):
                self.start_producer()

    def test_a_change_that_cannot_be_saved_does_not_count(self) -> None:
        isolations = self.folder / "udm-isolated.txt.tmp"
        isolations.mkdir()
        # The isolation holds, and the NRF learns that it has to try again
        self.assertEqual(self.notice(AMF, True), 500)
        self.assertEqual(self.get(AMF, self.token()).status, 403)
        self.assertEqual(self.reason(), "function_isolated")
        self.assertEqual(self.notice(AMF, False), 500)  # A release needs the file first
        self.get(AMF, self.token())
        self.assertEqual(self.reason(), "function_isolated")
        isolations.rmdir()
        self.assertEqual(self.notice(AMF, True), 204)
        self.restart()
        self.get(AMF, self.token())
        self.assertEqual(self.reason(), "function_isolated")

    def test_the_file_does_not_grow_without_end(self) -> None:
        for _ in range(620):  # Each one adds two lines
            self.assertEqual(self.claim(AMF).status, 200)
        self.assertLess(len(self.subscribers.read_text().splitlines()), 1_100)
        self.restart()
        self.assertEqual(self.get(AMF, self.token()).status, 200)


class ReleaseTests(NativeNrfTestCase):
    """The NRF and a function that keeps isolations are both restarted."""

    def producer_settings(self) -> dict[str, Any]:
        return {**super().producer_settings(), "isolations": str(self.folder / "udm-isolated.txt")}

    def test_a_release_that_was_missed_arrives_later(self) -> None:
        saved = self.folder / "udm-isolated.txt"
        self.hub.isolate(AMF.instance_id, "alice")
        self.until(lambda: AMF.instance_id in saved.read_text())
        port, nrf_port = self.udm_server.port, self.nrf_server.port
        self.udm_server.close()
        self.hub.release(AMF.instance_id, "alice")
        self.nrf_server.close()  # It forgets the notice that nobody took
        self.start_producer(port)
        self.assertIn(AMF.instance_id, saved.read_text())
        self.start_nrf(nrf_port)
        self.until(lambda: AMF.instance_id not in saved.read_text())

    def until(self, done: Any) -> None:
        end = time.monotonic() + 8
        while not done():
            self.assertLess(time.monotonic(), end, "nothing has changed")
            time.sleep(0.02)


class CertificateTests(NativeTestCase):
    more = {"idle_ms": 30_000}

    def shown(self) -> int:
        """Return the number of the certificate that the UDM shows on a new connection."""
        link, _ = self.raw(AMF, self.udm_server.port)
        found = link.getpeercert()
        link.close()
        assert found
        return int(str(found["serialNumber"]), 16)

    def replace(self, holder: services.Holder) -> None:
        for old, new in zip(self.holders[UDM.instance_id].paths, holder.paths, strict=True):
            os.replace(new, old)

    def test_a_new_certificate_is_used_without_a_restart(self) -> None:
        before, client = self.shown(), self.client(AMF, UDM)
        self.assertEqual(client.request("GET", "/").status, 404)
        self.replace(services.Holder(self.folder, self.authority, UDM))
        end = time.monotonic() + 8
        while self.shown() == before:
            self.assertLess(time.monotonic(), end)
            time.sleep(0.1)
        self.assertEqual(client.request("GET", "/").status, 404)  # Still the same connection

    def test_a_wrong_certificate_changes_nothing(self) -> None:
        before = self.shown()
        for wrong in (services.Holder(self.folder, self.authority, SMF), None):
            if wrong:
                self.replace(wrong)
            else:
                self.holders[UDM.instance_id].paths[0].write_text("damaged")
            time.sleep(1.3)
            self.assertEqual(self.shown(), before)
        self.assertIn("stays in use", self.udm_server.errors.read_text())

    def test_a_connection_ends_with_the_certificate_of_the_caller(self) -> None:
        short = services.Holder(self.folder, self.authority, AMF_2, lifetime=timedelta(seconds=3))
        self.holders[AMF_2.instance_id] = short
        link, _ = self.raw(AMF_2, self.udm_server.port)
        link.settimeout(8)
        start = time.monotonic()
        while link.recv(65_536):
            pass
        self.assertLess(time.monotonic() - start, 6)


class ThreadTests(SavingTestCase):
    """What must not depend on the order in which threads run."""

    more = {"threads": 4}

    def test_only_one_of_many_amfs_wins_a_subscriber(self) -> None:
        for turn in range(12):
            supi = f"imsi-0010100000001{turn:02}"
            self.assertEqual(self.authenticate(supi).status, 201)
            tokens = {who: self.token(who, UECM) for who in (AMF, AMF_2)}
            clients = [(who, self.client(who, UDM)) for who in (AMF, AMF_2) * 3]
            started = threading.Barrier(len(clients))

            def ask(item: tuple[Any, Any]) -> tuple[Any, int]:
                who, client = item
                started.wait(10)
                return who, client.request(
                    "PUT", f"/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access",
                    {"authorization": f"Bearer {tokens[who]}", "content-type": "application/json"},
                    json.dumps({
                        "amfInstanceId": who.instance_id, "guami": services.guami(who),
                        "ratType": "NR", "deregCallbackUri": "https://amf.example/callback",
                    }).encode()).status

            with ThreadPoolExecutor(len(clients)) as pool:
                answers = list(pool.map(ask, clients))
            winners = {who for who, status in answers if status in (200, 201)}
            self.assertEqual(len(winners), 1, answers)
            self.assertEqual([status for _, status in answers].count(201), 1)
            for _, client in clients:
                client.close()
        verify_audit_log(self.producer_log(), b"k" * 32)
        self.restart()  # The file must describe the same result

    def test_after_the_answer_to_an_isolation_nobody_gets_in(self) -> None:
        token, stop = self.token(), threading.Event()
        clients = [self.client(AMF, UDM) for _ in range(6)]
        results: list[tuple[float, int]] = []

        def ask(client: Any) -> None:
            while not stop.is_set():
                begin = time.monotonic()
                status = client.request("GET", PATH, {"authorization": f"Bearer {token}"}).status
                results.append((begin, status))

        with ThreadPoolExecutor(len(clients)) as pool:
            work = [pool.submit(ask, client) for client in clients]
            time.sleep(0.5)
            self.assertEqual(self.notice(AMF, True), 204)
            isolated_at = time.monotonic()
            time.sleep(0.5)
            stop.set()
            for item in work:
                item.result(10)
        self.assertIn(200, {status for begin, status in results if begin < isolated_at - 0.1})
        after = [status for begin, status in results if begin > isolated_at]
        self.assertGreater(len(after), 20)
        self.assertEqual(set(after), {403})
        self.assertEqual(verify_audit_log(self.producer_log(), b"k" * 32)[0],
                         len(self.producer_log().read_text().splitlines()))

    def test_a_rate_holds_for_all_connections_together(self) -> None:
        self.scp_server.close()
        self.limit = services.RateLimit(0.001, 10)
        self.start_proxy()
        token = self.token()
        with ThreadPoolExecutor(8) as pool:
            statuses = list(pool.map(
                lambda _: self.through_proxy(AMF, token, self.proof(AMF, "UDM")).status, range(15)))
        self.assertEqual((statuses.count(200), statuses.count(429)), (10, 5))

    def test_wrong_numbers_of_threads_are_refused(self) -> None:
        for count in (0, 17, 1.5, "2", True):
            settings = {**self.settings(SCP, "proxy", self.proxy_settings(), 0), "threads": count}
            with self.subTest(count=count), self.assertRaisesRegex(RuntimeError, "threads"):
                Program(settings, self.folder)


class Ipv6Tests(NativeTestCase):
    def setUp(self) -> None:
        try:
            with socket.create_server(("::1", 0), family=socket.AF_INET6):
                pass
        except OSError:
            self.skipTest("this computer has no IPv6")
        super().setUp()

    def test_the_proxy_reaches_a_udm_over_ipv6(self) -> None:
        for host in ("::1", "::"):
            with self.subTest(host=host):
                self.udm_server.close()
                self.scp_server.close()
                settings = self.settings(UDM, "producer", self.producer_settings(), 0)
                settings["listen"]["host"] = host
                self.udm_server = self.run_program(settings)
                value = self.proxy_settings()
                value["routes"][services.ROOT]["host"] = "::1"
                self.scp_server = self.run_program(self.settings(SCP, "proxy", value, 0))
                answer = self.through_proxy(AMF, self.token(), self.proof(AMF, "UDM"))
                self.assertEqual(answer.status, 403)  # It decided, after a restart without a file
                self.assertEqual(self.last_reason(), "subscriber_not_served")

    def test_names_and_broken_addresses_are_refused(self) -> None:
        for host in ("localhost", "::g", "[::1]", "1.2.3", "", "::1%lo0"):
            settings = self.settings(UDM, "producer", self.producer_settings(), 0)
            settings["listen"]["host"] = host
            with self.subTest(host=host), self.assertRaisesRegex(RuntimeError, "IPv4 or IPv6"):
                Program(settings, self.folder)
