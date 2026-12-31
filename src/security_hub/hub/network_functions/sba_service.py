#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: NRF and SCP as HTTP/2 services with 3GPP paths and errors (sba extra).

Paths and fields follow TS 29.510 (NRF) and TS 29.500 (headers, errors), as far as this lab
uses them. They cover a small part of these interfaces. ``udm_service.py`` has the UDM.

The classes ending in ``Service`` translate between HTTP and the decisions in ``sba.py`` and
``sba_proxy.py``. They decide nothing themselves. The other classes work in the opposite
direction: ``StatusNotifier``, ``RemoteNrf``, and ``RemoteWatch`` send requests.
"""

from __future__ import annotations

import json
import queue
import re
import threading
from collections.abc import Callable, Collection, Mapping
from urllib.parse import unquote_to_bytes, urlencode

from security_hub.files import parse_json

from .http2 import Http2Client, Request, Response
from .sba import LabNrf, NfAddress, NfIdentity, SbaError, slice_claim, unverified_claim
from .sba_proxy import LabScp, SignalingBaseline, SignalingReport, judge

PROOF = "3gpp-sbi-client-credentials"
TARGET = "3gpp-sbi-target-apiroot"
_INSTANCE = re.compile(r"/nnrf-nfm/v1/nf-instances/([0-9a-f-]{36})")
_ISOLATION = re.compile(r"/lab-isolation/v1/functions/([0-9a-f-]{36})")
_SCOPE = re.compile(r"[A-Za-z0-9_:-]+( [A-Za-z0-9_:-]+)*")
_CONNECTIONS = 8  # From the proxy to each function
NOTIFY = "/lab-callback/v1/nf-status"
_NO_STORE = {"cache-control": "no-store", "pragma": "no-cache"}
_NETWORK = re.compile(r"[0-9]{3}-[0-9]{2,3}")
_TYPE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_BROKEN = re.compile(r"%(?![0-9A-Fa-f]{2})")
_INVALID_TOKEN = {
    "token_not_authentic", "token_from_another_issuer", "token_time_not_valid",
    "token_expired", "token_lasts_too_long",
}
_NOT_THIS_AMF = {"not_the_registered_amf", "guami_of_another_network"}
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
    if reason in ("too_many_requests", "too_many_subscribers"):
        return problem(429, "NF_CONGESTION_RISK", {"retry-after": "1"})
    if reason == "no_room_for_subscribers":
        return problem(503, "NF_CONGESTION", {"retry-after": "1"})
    if reason == "reauthentication_required":  # TS 29.503 table 6.2.7.3-1
        return problem(403, "REAUTHENTICATION_REQUIRED")
    if reason in _NOT_THIS_AMF:
        return problem(403, "INVALID_GUAMI")
    if reason == "token_of_another_function":
        return problem(403, "TOKEN_CCA_MISMATCH" if proof else "ACCESS_TOKEN_CLAIM_MISMATCH")
    if reason in _CLAIM_MISMATCH:
        return problem(403, "ACCESS_TOKEN_CLAIM_MISMATCH")
    return problem(403, "CCA_VERIFICATION_FAILURE" if reason.startswith("proof_") else "")


class NrfService:
    """Registration, discovery, and tokens over the network.

    ``hub_id`` is the only caller that may isolate or release a function. That interface
    is this project's own: 3GPP leaves it to the operator (TR 33.794 clause 8.2).

    ``registered`` is told each function that registers. ``StatusNotifier.resend`` uses it
    to repeat the isolations for a receiver that has restarted.
    """

    def __init__(
        self, nrf: LabNrf, hub_id: str, registered: Callable[[str], None] | None = None
    ) -> None:
        self._nrf, self._hub_id, self._lifetime_s = nrf, hub_id, nrf.token_lifetime_s
        self._registered = registered

    def handle(self, caller: NfIdentity, request: Request) -> Response:
        """Answer one request."""
        path, _, query = request.path.partition("?")
        proof = request.headers.get(PROOF)
        try:
            if (request.method, path) == ("POST", "/oauth2/token"):
                return self._token(caller, request, proof)
            if (request.method, path) == ("GET", "/nnrf-disc/v1/nf-instances"):
                return self._discover(caller, query, proof)
            if match := _INSTANCE.fullmatch(path):
                return self._manage(caller, request, match[1])
            if match := _ISOLATION.fullmatch(path):
                return self._isolate(caller, request.method, query, match[1])
        except SbaError as error:
            return refusal(error, path, "", proof)
        except ValueError:
            return problem(400, "MANDATORY_IE_INCORRECT")
        return problem(404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")

    def _manage(self, caller: NfIdentity, request: Request, name: str) -> Response:
        """Register or deregister the caller itself, and nobody else."""
        if name != caller.instance_id:
            with self._nrf.recorded("nf_register", caller.instance_id, name):
                raise SbaError("registration_of_another_function")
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
        new = self._nrf.register(caller)
        if self._registered:
            self._registered(name)
        # Slices and services in the request are ignored: the operator's profile decides
        return answer(201 if new else 200, {
            "nfInstanceId": name, "nfType": caller.nf_type, "nfStatus": "REGISTERED",
        }, {"location": f"/nnrf-nfm/v1/nf-instances/{name}"} if new else None)

    def _discover(self, caller: NfIdentity, query: str, proof: str | None) -> Response:
        """Return the producers that the consumer may use, for one service.

        The slice is optional in TS 29.510. Without it, any slice of the consumer counts.
        """
        fields = read_fields(query)
        # The type goes into the audit log, so it must not contain just anything
        if not _TYPE.fullmatch(fields.get("target-nf-type", "")):
            raise ValueError
        try:
            found = self._nrf.discover(
                caller, fields["target-nf-type"], fields["service-names"],
                read_slice(fields["snssais"]) if "snssais" in fields else None, proof=proof,
                claimed_type=fields["requester-nf-type"],
            )
        except KeyError:
            raise ValueError from None
        except SbaError as error:
            if str(error) != "no_authorized_producer":
                raise
            found = ()
        return answer(200, {"validityPeriod": self._lifetime_s, "nfInstances": [
            {
                "nfInstanceId": name, "nfType": fields["target-nf-type"], "nfStatus": "REGISTERED",
                **_reach(name, self._nrf.address(name), fields["service-names"]),
            } for name in found
        ]})

    def _token(self, caller: NfIdentity, request: Request, proof: str | None) -> Response:
        """Issue a token, or return an OAuth 2.0 error (TS 29.510 clause 5.4.2.2)."""
        if request.headers.get("content-type") != "application/x-www-form-urlencoded":
            return problem(415)
        try:
            fields = read_fields(request.body.decode())
            if fields["grant_type"] != "client_credentials":
                return answer(400, {"error": "unsupported_grant_type"}, _NO_STORE)
            consumer = caller.instance_id if proof is None else unverified_claim(proof, "sub")
            if fields["nfInstanceId"] != consumer:
                return answer(400, {"error": "invalid_client"}, _NO_STORE)
            scope, target = fields["scope"], fields.get("targetNfInstanceId")
            # The type may be left out when the request names one producer
            target_type = fields.get("targetNfType") or (
                self._nrf.nf_type(target) or "unknown" if target else fields["targetNfType"]
            )
            if not _SCOPE.fullmatch(scope) or not _TYPE.fullmatch(target_type):
                raise ValueError
            slices = fields.get("targetSnssaiList")
            s_nssai = None if slices is None else read_slice(slices)
            plmn, own_plmn = (
                read_plmn(parse_json(fields[name])) if name in fields else None
                for name in ("targetPlmn", "requesterPlmn")
            )
        except (KeyError, ValueError):
            return answer(400, {"error": "invalid_request"}, _NO_STORE)
        try:
            token = self._nrf.request_token(
                caller, target_type, scope, s_nssai, proof=proof, plmn=plmn,
                target=target, claimed_type=fields.get("nfType"), claimed_plmn=own_plmn,
            )
        except SbaError as error:
            if str(error).startswith("proof_"):
                raise
            code = {
                "no_authorized_producer": "invalid_scope", "slice_not_allowed": "invalid_scope",
                "claims_do_not_match_certificate": "invalid_client",
            }.get(str(error), "unauthorized_client")
            return answer(400, {"error": code}, _NO_STORE)
        return answer(200, {
            "access_token": token, "token_type": "Bearer", "expires_in": self._lifetime_s,
            "scope": scope,
        }, _NO_STORE)

    def _isolate(self, caller: NfIdentity, method: str, query: str, name: str) -> Response:
        """Follow the Hub, and only the Hub."""
        event = "nf_release" if method == "DELETE" else "nf_isolate"
        if caller.instance_id != self._hub_id:
            with self._nrf.recorded(event, caller.instance_id, name):
                raise SbaError("not_the_hub")
        if method not in ("PUT", "DELETE"):
            return problem(405)
        if query not in ("", "operator=true"):  # A misspelled word must not change the meaning
            raise ValueError
        # The change comes first, so that a failing log does not keep a function connected
        try:
            with self._nrf.recorded(event, caller.instance_id, name):
                if method == "DELETE":
                    self._nrf.release(name)
                elif not self._nrf.isolate(name, keep_last=not query):
                    raise SbaError("limit_for_automatic_isolation")
        except SbaError:
            return answer(200, {"isolated": False})
        return Response(204) if method == "DELETE" else answer(200, {"isolated": True})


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
        if request.path == NOTIFY:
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
    over the network. A receiver that restarts has forgotten the isolations. It registers at
    the NRF again, and ``resend`` then tells it all of them. For that, the names of the
    receivers must be their instance ids.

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

    def resend(self, name: str, isolated: Callable[[], Collection[str]]) -> None:
        """Tell one receiver every isolation again. Another function is ignored."""
        with self._changed:
            # Asked in here: a release in the meantime then comes after this, and wins
            for instance_id in isolated() if name in self._pending else ():
                self._pending[name].setdefault(instance_id, True)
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
                    "POST", NOTIFY, {"content-type": "application/json"}, _json({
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


def _reach(name: str, address: NfAddress | None, services: str) -> dict[str, object]:
    """Return the part of a profile that says where each of the services is.

    The scheme is always ``https``: a function of this lab has no port without TLS.
    """
    if address is None:
        return {}
    versions = {item: address.versions.get(item, "1.0.0") for item in services.split(" ")}
    return {"fqdn": address.host, "nfServices": [{
        "serviceInstanceId": f"{name}-{item}", "serviceName": item,
        "versions": [{"apiVersionInUri": f"v{text.split('.')[0]}", "apiFullVersion": text}],
        "scheme": "https", "nfServiceStatus": "REGISTERED", "fqdn": address.host,
        "ipEndPoints": [{"port": address.port}],
    } for item, text in versions.items()]}


def _json(value: object) -> bytes:
    """Return compact JSON."""
    return json.dumps(value, separators=(",", ":")).encode()


def answer(status: int, value: object, headers: Mapping[str, str] | None = None) -> Response:
    """Return a JSON answer."""
    return Response(status, {"content-type": "application/json", **(headers or {})}, _json(value))


def read_fields(text: str) -> dict[str, str]:
    """Read ``name=value`` pairs with percent encoding.

    Python's own function skips empty values and repairs damaged ones. Two programs could
    then read the same request in two ways, so anything unclear is refused.
    """
    result: dict[str, str] = {}
    for pair in text.split("&") if text else ():
        parts = [part.replace("+", " ") for part in pair.partition("=")[::2]]
        if not all(parts) or any(_BROKEN.search(part) for part in parts):
            raise ValueError("a field is not valid")
        name, value = (unquote_to_bytes(part).decode() for part in parts)
        if name in result:
            raise ValueError("a field is repeated")
        result[name] = value
    return result


def read_slice(text: str) -> str:
    """Read one slice from JSON: an Snssai, or a list with exactly one."""
    value = parse_json(text)
    if isinstance(value, list) and len(value) == 1:
        value = value[0]
    if not isinstance(value, dict) or set(value) - {"sst", "sd"} or type(value.get("sst")) is not int:
        raise ValueError("expected one slice")
    if not isinstance(value.get("sd", ""), str):
        raise ValueError("expected one slice")
    result = f"{value['sst']}-{value['sd'].lower()}" if "sd" in value else str(value["sst"])
    slice_claim(result)  # Refuses numbers and texts that are no slice
    return result


def read_plmn(value: object) -> str:
    """Read a network, such as ``{"mcc": "001", "mnc": "01"}``."""
    if not isinstance(value, dict) or set(value) != {"mcc", "mnc"} or not all(
        isinstance(part, str) for part in value.values()
    ):
        raise ValueError("expected a network")
    if not _NETWORK.fullmatch(result := f"{value['mcc']}-{value['mnc']}"):
        raise ValueError("expected a network")
    return result
