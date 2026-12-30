#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: NRF, producer, and SCP as HTTP/2 services with 3GPP paths and errors (sba extra).

Paths and fields follow TS 29.510 (NRF), TS 29.500 (headers, errors), and TS 29.503 (UDM),
as far as this lab uses them. They cover a small part of these interfaces.

The classes ending in ``Service`` translate between HTTP and the decisions in ``sba.py`` and
``sba_proxy.py``. They decide nothing themselves. The other classes work in the opposite
direction: ``StatusNotifier``, ``RemoteNrf``, and ``RemoteWatch`` send requests.
"""

from __future__ import annotations

import json
import queue
import re
import threading
from collections.abc import Callable, Mapping
from urllib.parse import parse_qs, urlencode, urlsplit

from security_hub.files import parse_json

from .http2 import Http2Client, Request, Response
from .sba import LabNrf, LabProducer, NfIdentity, SbaError, slice_claim, unverified_claim
from .sba_proxy import LabScp, SignalingBaseline, SignalingReport, judge

PROOF = "3gpp-sbi-client-credentials"
TARGET = "3gpp-sbi-target-apiroot"
_INSTANCE = re.compile(r"/nnrf-nfm/v1/nf-instances/([0-9a-f-]{36})")
_ISOLATION = re.compile(r"/lab-isolation/v1/functions/([0-9a-f-]{36})")
_SCOPE = re.compile(r"[A-Za-z0-9_:-]+( [A-Za-z0-9_:-]+)*")
_CONNECTIONS = 8  # From the proxy to each function
_NOTIFY = "/lab-callback/v1/nf-status"
_NO_STORE = {"cache-control": "no-store", "pragma": "no-cache"}
_INVALID_TOKEN = {
    "token_not_authentic", "token_from_another_issuer", "token_time_not_valid",
    "token_expired", "token_lasts_too_long",
}
_CLAIM_MISMATCH = {
    "token_for_another_network", "token_for_another_audience", "slice_not_allowed",
}


def problem(status: int, cause: str = "", headers: Mapping[str, str] | None = None) -> Response:
    """Return an error as ProblemDetails (TS 29.571).

    The exact reason is in the audit log only, because it would help an attacker.
    """
    body = {"status": status, **({"cause": cause} if cause else {})}
    return Response(
        status, {"content-type": "application/problem+json", **(headers or {})}, _json(body)
    )


def refusal(error: SbaError, api: str, service: str, proof: str | None) -> Response:
    """Turn a reason into the answer that TS 29.500 clauses 6.7.3 and 6.7.5 ask for."""
    reason, realm = str(error), f'Bearer realm="{api}"'
    if reason == "token_missing":
        return problem(401, headers={"www-authenticate": realm})
    if reason in _INVALID_TOKEN:
        return problem(401, headers={"www-authenticate": f'{realm}, error="invalid_token"'})
    if reason == "service_not_allowed":
        challenge = f'{realm}, error="insufficient_scope", scope="{service}"'
        return problem(403, headers={"www-authenticate": challenge})
    if reason == "too_many_requests":
        return problem(429, "NF_CONGESTION_RISK", {"retry-after": "1"})
    if reason == "token_of_another_function":
        return problem(403, "TOKEN_CCA_MISMATCH" if proof else "ACCESS_TOKEN_CLAIM_MISMATCH")
    if reason in _CLAIM_MISMATCH:
        return problem(403, "ACCESS_TOKEN_CLAIM_MISMATCH")
    return problem(403, "CCA_VERIFICATION_FAILURE" if reason.startswith("proof_") else "")


class NrfService:
    """Registration, discovery, and tokens over the network.

    ``hub_id`` is the only caller that may isolate or release a function. That interface
    is this project's own: 3GPP leaves it to the operator (TR 33.794 clause 8.2).
    """

    def __init__(self, nrf: LabNrf, hub_id: str) -> None:
        self._nrf, self._hub_id, self._lifetime_s = nrf, hub_id, nrf.token_lifetime_s

    def handle(self, caller: NfIdentity, request: Request) -> Response:
        """Answer one request."""
        url = urlsplit(request.path)
        proof = request.headers.get(PROOF)
        try:
            if (request.method, url.path) == ("POST", "/oauth2/token"):
                return self._token(caller, request, proof)
            if (request.method, url.path) == ("GET", "/nnrf-disc/v1/nf-instances"):
                return self._discover(caller, url.query, proof)
            if match := _INSTANCE.fullmatch(url.path):
                return self._manage(caller, request, match[1])
            if match := _ISOLATION.fullmatch(url.path):
                return self._isolate(caller, request.method, url.query, match[1])
        except SbaError as error:
            return refusal(error, url.path, "", proof)
        except ValueError:
            return problem(400, "MANDATORY_IE_INCORRECT")
        return problem(404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")

    def _manage(self, caller: NfIdentity, request: Request, name: str) -> Response:
        """Register or deregister the caller itself, and nobody else."""
        if name != caller.instance_id:
            return problem(403)
        if request.method == "DELETE":
            self._nrf.deregister(caller)
            return Response(204)
        if request.method != "PUT":
            return problem(405)
        profile = parse_json(request.body.decode())
        if not isinstance(profile, dict) or (
            profile.get("nfInstanceId"), profile.get("nfType"), profile.get("nfStatus")
        ) != (caller.instance_id, caller.nf_type, "REGISTERED"):
            raise ValueError
        self._nrf.register(caller)
        # Slices and services in the request are ignored: the operator's profile decides
        return _answer(201, {
            "nfInstanceId": name, "nfType": caller.nf_type, "nfStatus": "REGISTERED",
        })

    def _discover(self, caller: NfIdentity, query: str, proof: str | None) -> Response:
        """Return the producers that the consumer may use, for one service and slice."""
        fields = _single(parse_qs(query, strict_parsing=True))
        if "requester-nf-type" not in fields:
            raise ValueError
        try:
            found = self._nrf.discover(
                caller, fields["target-nf-type"], fields["service-names"],
                _slice(fields["snssais"]), proof=proof,
            )
        except KeyError:
            raise ValueError from None
        except SbaError as error:
            if str(error) != "no_authorized_producer":
                raise
            found = ()
        return _answer(200, {"validityPeriod": self._lifetime_s, "nfInstances": [
            {"nfInstanceId": name, "nfType": fields["target-nf-type"], "nfStatus": "REGISTERED"}
            for name in found
        ]})

    def _token(self, caller: NfIdentity, request: Request, proof: str | None) -> Response:
        """Issue a token, or return an OAuth 2.0 error (TS 29.510 clause 5.4.2.2)."""
        if request.headers.get("content-type") != "application/x-www-form-urlencoded":
            return problem(415)
        try:
            fields = _single(parse_qs(request.body.decode(), strict_parsing=True))
            if fields["grant_type"] != "client_credentials":
                return _answer(400, {"error": "unsupported_grant_type"}, _NO_STORE)
            consumer = caller.instance_id if proof is None else unverified_claim(proof, "sub")
            if fields["nfInstanceId"] != consumer:
                return _answer(400, {"error": "invalid_client"}, _NO_STORE)
            scope, target = fields["scope"], fields.get("targetNfInstanceId")
            # The type may be left out when the request names one producer
            target_type = fields.get("targetNfType") or (
                self._nrf.nf_type(target) or "unknown" if target else fields["targetNfType"]
            )
            if not _SCOPE.fullmatch(scope):
                raise ValueError
            s_nssai = _slice(fields["targetSnssaiList"])
            plmn = _plmn(fields["targetPlmn"]) if "targetPlmn" in fields else None
        except (KeyError, ValueError):
            return _answer(400, {"error": "invalid_request"}, _NO_STORE)
        try:
            token = self._nrf.request_token(
                caller, target_type, scope, s_nssai, proof=proof, plmn=plmn,
                target=target,
            )
        except SbaError as error:
            if str(error).startswith("proof_"):
                raise
            code = {
                "no_authorized_producer": "invalid_scope", "slice_not_allowed": "invalid_scope",
            }.get(str(error), "unauthorized_client")
            return _answer(400, {"error": code}, _NO_STORE)
        return _answer(200, {
            "access_token": token, "token_type": "Bearer", "expires_in": self._lifetime_s,
            "scope": scope,
        }, _NO_STORE)

    def _isolate(self, caller: NfIdentity, method: str, query: str, name: str) -> Response:
        """Follow the Hub, and only the Hub."""
        if caller.instance_id != self._hub_id:
            return problem(403)
        if method == "PUT":
            done = self._nrf.isolate(name, keep_last=query != "operator=true")
            return _answer(200, {"isolated": done})
        if method == "DELETE":
            self._nrf.release(name)
            return Response(204)
        return problem(405)


class ProducerService:
    """A producer that serves resources only after its own checks.

    ``resources`` maps a service to a function that returns the content of a path, or
    None if there is none. A request names its slice in ``single-nssai``, as sm-data does in
    TS 29.503.
    """

    def __init__(
        self, producer: LabProducer, nrf_id: str,
        resources: Mapping[str, Callable[[str], object | None]],
    ) -> None:
        self._producer, self._nrf_id, self._resources = producer, nrf_id, dict(resources)

    def handle(self, caller: NfIdentity, request: Request) -> Response:
        """Answer one request."""
        url = urlsplit(request.path)
        if url.path == _NOTIFY:
            return read_notice(caller, request, self._nrf_id, self._producer.isolation_changed)
        service = url.path.split("/")[1] if url.path.startswith("/") else ""
        if service not in self._resources:
            return problem(404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")
        proof = request.headers.get(PROOF)
        try:
            s_nssai = _slice(_single(parse_qs(url.query, strict_parsing=True))["single-nssai"])
        except (KeyError, ValueError):
            return problem(400, "MANDATORY_QUERY_PARAM_INCORRECT")
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        try:
            self._producer.handle(
                caller, token if scheme.lower() == "bearer" else "", service, s_nssai,
                proof=proof,
            )
        except SbaError as error:
            return refusal(error, f"/{service}", service, proof)
        if request.method != "GET":
            return problem(405)
        content = self._resources[service](url.path)
        return problem(404, "DATA_NOT_FOUND") if content is None else _answer(200, content)


class ScpService:
    """Forward requests to known functions, and only to those.

    ``routes`` maps an address in ``3gpp-Sbi-Target-apiRoot`` to the function's type and
    to a way to open a connection to it. The caller cannot name any other address.
    """

    # Everything else, such as a forwarding header that the caller made up, is dropped
    _PASSED = ("authorization", PROOF, "content-type", "accept")

    def __init__(
        self, scp: LabScp, nrf_id: str, routes: Mapping[str, tuple[str, Callable[[], Http2Client]]]
    ) -> None:
        self._scp, self._nrf_id = scp, nrf_id
        self._kinds = {root: kind for root, (kind, _) in routes.items()}
        self._idle: dict[str, queue.LifoQueue[Http2Client]] = {}
        for root, (_, connect) in routes.items():
            self._idle[root] = queue.LifoQueue()
            for _ in range(_CONNECTIONS):  # Each one connects when it is first used
                self._idle[root].put(connect())

    def handle(self, caller: NfIdentity, request: Request) -> Response:
        """Check, forward, and count one request."""
        if request.path == _NOTIFY:
            return read_notice(caller, request, self._nrf_id, self._scp.isolation_changed)
        root = request.headers.get(TARGET, "")
        if root not in self._kinds:
            return problem(400, "MANDATORY_IE_INCORRECT")
        kind, proof = self._kinds[root], request.headers.get(PROOF)
        operation = kind, request.path.split("?")[0].split("/")[1] if "/" in request.path else ""
        answer = None
        try:
            self._scp.check(caller, proof)
            answer = self._send(root, request)
            return Response(answer.status, {
                name: value for name, value in answer.headers.items() if name != "content-length"
            }, answer.body)
        except SbaError as error:
            answer = refusal(error, request.path.split("?")[0], "", proof)
            return answer
        except queue.Empty:
            return problem(503, "NF_CONGESTION", {"retry-after": "1"})
        except OSError:
            return problem(504, "TARGET_NF_NOT_REACHABLE")
        finally:
            self._scp.observe(caller, operation, answer is not None and answer.status in (401, 403))

    def close(self) -> None:
        """End the connections that are not in use."""
        for idle in self._idle.values():
            for client in list(idle.queue):
                client.close()

    def _send(self, root: str, request: Request) -> Response:
        """Use a free connection to a function, or raise queue.Empty after a second."""
        client = self._idle[root].get(timeout=1)
        try:
            return client.request(
                request.method, request.path,
                {name: request.headers[name] for name in self._PASSED if name in request.headers},
                request.body,
            )
        finally:
            self._idle[root].put(client)


class StatusNotifier:
    """Tell other functions over the network that one was isolated or is back.

    The message has the form of a 3GPP notice without the profile, but nobody subscribes
    over the network, and a receiver that restarts is not told again. It then relies on
    the NRF, which issues no new token.

    Each receiver has its own thread, so a dead one does not delay the others. Only the
    newest state of a function counts. It is sent again until the receiver confirms it.
    Give ``isolation_changed`` to ``LabNrf.subscribe``.
    """

    def __init__(self, receivers: Mapping[str, Http2Client], retry_s: float = 1.0) -> None:
        self._retry_s = retry_s
        self._changed = threading.Condition()
        self._pending: dict[str, dict[str, bool]] = {name: {} for name in receivers}
        self._closed = False
        for name, client in receivers.items():
            threading.Thread(target=self._send, args=(name, client), daemon=True).start()

    def isolation_changed(self, instance_id: str, isolated: bool) -> None:
        """Send the new state to every receiver, without waiting for them."""
        with self._changed:
            for states in self._pending.values():
                states[instance_id] = isolated
            self._changed.notify_all()

    def wait(self, timeout_s: float = 5.0) -> bool:
        """Return True when every receiver has confirmed everything."""
        with self._changed:
            return self._changed.wait_for(lambda: not any(self._pending.values()), timeout_s)

    def close(self) -> None:
        """Stop the threads."""
        with self._changed:
            self._closed = True
            self._changed.notify_all()

    def _send(self, name: str, client: Http2Client) -> None:
        """Deliver the states for one receiver."""
        while True:
            with self._changed:
                self._changed.wait_for(lambda: self._closed or self._pending[name])
                if self._closed:
                    return
                instance_id, isolated = next(iter(self._pending[name].items()))
            try:
                done = client.request(
                    "POST", _NOTIFY, {"content-type": "application/json"}, _json({
                        "event": "NF_DEREGISTERED" if isolated else "NF_REGISTERED",
                        "nfInstanceUri": f"/nnrf-nfm/v1/nf-instances/{instance_id}",
                    }),
                ).status == 204
            except OSError:
                done = False
            with self._changed:
                if done and self._pending[name].get(instance_id) is isolated:
                    del self._pending[name][instance_id]
                    self._changed.notify_all()
                elif not done:
                    self._changed.wait_for(lambda: self._closed, self._retry_s)


class RemoteNrf:
    """The Hub's way to an NRF on another host. Use it as the ``enforcer`` of the Hub."""

    def __init__(self, client: Http2Client) -> None:
        self._client = client

    def isolate(self, instance_id: str, *, keep_last: bool = True) -> bool:
        """Ask the NRF to cut a function off."""
        answer = self._client.request(
            "PUT", f"/lab-isolation/v1/functions/{instance_id}"
            + ("" if keep_last else "?operator=true"),
        )
        if answer.status != 200:
            raise OSError(f"the NRF did not isolate the function: status {answer.status}")
        return parse_json(answer.body.decode()).get("isolated") is True

    def release(self, instance_id: str) -> None:
        """Ask the NRF to end an isolation."""
        answer = self._client.request("DELETE", f"/lab-isolation/v1/functions/{instance_id}")
        if answer.status != 204:
            raise OSError(f"the NRF did not release the function: status {answer.status}")


class RemoteWatch:
    """The Hub's way to the counts of the C++ proxy. Use it as the ``watch`` of ``LabScp``.

    The proxy starts a new window with each answer. If an answer is lost, so is its window.
    """

    def __init__(
        self, client: Http2Client, baselines: Mapping[str, SignalingBaseline]
    ) -> None:
        self._client, self._baselines = client, dict(baselines)

    def observe(self, nf: NfIdentity, operation: tuple[str, str], refused: bool) -> None:
        """The proxy itself counts, so nobody else may."""
        raise TypeError("the C++ proxy counts by itself")

    def finish_window(self) -> tuple[SignalingReport, ...]:
        """Fetch the counts and judge them."""
        answer = self._client.request("POST", "/lab-signaling/v1/windows")
        if answer.status != 200:
            raise OSError(f"the proxy did not report: status {answer.status}")
        return tuple(
            judge(
                self._baselines,
                NfIdentity(item["nfInstanceId"], item["nfType"], item["plmn"]),
                item["requests"], item["refusals"], item["unusual"],
            )
            for item in parse_json(answer.body.decode())["functions"]
        )


def read_notice(
    caller: NfIdentity, request: Request, nrf_id: str, changed: Callable[[str, bool], None]
) -> Response:
    """Take a notice, but only from the NRF."""
    if caller.instance_id != nrf_id:
        return problem(403)
    try:
        notice = parse_json(request.body.decode())
        match = _INSTANCE.fullmatch(notice["nfInstanceUri"])
        isolated = {"NF_DEREGISTERED": True, "NF_REGISTERED": False}[notice["event"]]
        if request.method != "POST" or not match:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        return problem(400, "MANDATORY_IE_INCORRECT")
    changed(match[1], isolated)
    return Response(204)


def token_request(
    consumer: NfIdentity, nf_type: str, service: str, s_nssai: str, **more: str
) -> tuple[str, str, dict[str, str], bytes]:
    """Return a token request: method, path, headers, and body."""
    return "POST", "/oauth2/token", {"content-type": "application/x-www-form-urlencoded"}, (
        urlencode({
            "grant_type": "client_credentials", "nfInstanceId": consumer.instance_id,
            "nfType": consumer.nf_type, "targetNfType": nf_type, "scope": service,
            "targetSnssaiList": json.dumps([slice_claim(s_nssai)]), **more,
        }).encode()
    )


def _json(value: object) -> bytes:
    """Return compact JSON."""
    return json.dumps(value, separators=(",", ":")).encode()


def _answer(status: int, value: object, headers: Mapping[str, str] | None = None) -> Response:
    """Return a JSON answer."""
    return Response(status, {"content-type": "application/json", **(headers or {})}, _json(value))


def _single(fields: Mapping[str, list[str]]) -> dict[str, str]:
    """Return fields that appear once. A repeated one could be read in two ways."""
    if any(len(values) != 1 for values in fields.values()):
        raise ValueError("a field is repeated")
    return {name: values[0] for name, values in fields.items()}


def _slice(text: str) -> str:
    """Read one slice from JSON: an Snssai, or a list with exactly one."""
    value = parse_json(text)
    if isinstance(value, list) and len(value) == 1:
        value = value[0]
    if not isinstance(value, dict) or set(value) - {"sst", "sd"} or type(value.get("sst")) is not int:
        raise ValueError("expected one slice")
    if "sd" not in value:
        return str(value["sst"])
    if not isinstance(value["sd"], str):
        raise ValueError("expected one slice")
    return f"{value['sst']}-{value['sd'].lower()}"


def _plmn(text: str) -> str:
    """Read a network from JSON."""
    value = parse_json(text)
    if not isinstance(value, dict) or set(value) != {"mcc", "mnc"}:
        raise ValueError("expected a network")
    return f"{value['mcc']}-{value['mnc']}"
