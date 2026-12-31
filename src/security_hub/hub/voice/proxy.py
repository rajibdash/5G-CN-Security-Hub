#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The P-CSCF's side of the voice guard: ask the Hub, but never wait for it to save a life.

Every rule of this repository ends access when the Hub does not answer. That is right for an
AI agent, and wrong for a person who calls for help. So this client treats the two kinds of
calls differently:

- **A normal call** needs the Hub's answer. Without it, there is no call.
- **An emergency call** is offered to the Hub. If the Hub refuses, fails, or does not answer in
  time, the client asks the policy function directly.

The decision that a call is an emergency comes from the P-CSCF, which compares the called
number with its list (TS 23.167). The device cannot claim it.

A call that went past the Hub is reported when the Hub is back, so that a person can look at
it. Until then its flow is known to the core as an emergency flow. The guard asks the core
before it closes a flow that it does not know, and so leaves this one alone.
"""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Protocol

from security_hub.checks import require_name

from ..audit.witness import Client
from .guard import QOS, Flow, Media

_REMEMBERED = 10_000  # Reports that wait for the Hub; the oldest are dropped


class DirectCore(Protocol):
    """The way from the P-CSCF to the policy function that does not lead through the Hub.

    Opening a flow that is open already, or closing one that is closed, must change nothing,
    because the answer to the first attempt may have been lost.
    """

    def open(self, flow: Flow) -> None:
        """Let this flow carry data."""
        ...

    def close(self, flow_id: str) -> None:
        """End a flow."""
        ...


@dataclass
class _Emergency:
    """An emergency call, as this client knows it."""

    address: str
    direct: bool = False  # Whether the Hub is no longer asked
    flows: set[str] = field(default_factory=set)


class VoiceProxy:
    """Send the steps of calls to the Hub, for one P-CSCF.

    ``hub`` must give up quickly: its time limit is what an emergency caller waits when the
    Hub hangs, once for the call and not again for its flows. About one second fits. The lock
    is never held while anything is sent, so that no call waits for another one.
    """

    def __init__(self, hub: Client, core: DirectCore) -> None:
        self._hub, self._core = hub, core
        self._emergency: dict[str, _Emergency] = {}
        # What the Hub has still to hear: the path and the call
        self._late: deque[tuple[str, str]] = deque(maxlen=_REMEMBERED)
        self._lock = threading.Lock()

    def start_call(
        self, call_id: str, address: str, shown: str, called: str, *, emergency: bool = False
    ) -> None:
        """Start a call. A normal one raises ValueError or OSError if it may not start."""
        body: dict[str, object] = {
            "call_id": call_id, "address": address, "shown": shown, "called": called,
            "emergency": emergency,
        }
        if not emergency:
            self._hub.post("/v1/voice/call", body)
            return
        call = _Emergency(address)
        with self._lock:
            if self._emergency.setdefault(require_name(call_id, "call_id"), call) is not call:
                raise ValueError("this call exists already")
        try:
            self._hub.post("/v1/voice/call", body)
        except Exception:  # Whatever went wrong must not cost the call
            self._go_direct(call_id, call)

    def open_flow(self, call_id: str, media: Media, remote: tuple[str, int], bps: int) -> str:
        """Open a flow, and return its name.

        If neither the Hub nor the core opens the flow of an emergency call, the error of the
        core is raised, and the P-CSCF can try again.
        """
        call = self._emergency.get(call_id)
        if call is None or not call.direct:
            try:
                answer = self._hub.post("/v1/voice/flow", {
                    "call_id": call_id, "media": media.value, "remote": list(remote), "bps": bps,
                })
                flow_id = str(answer["flow_id"])
            except Exception:
                if call is None:
                    raise
                self._go_direct(call_id, call)
            else:
                if call:
                    call.flows.add(flow_id)
                return flow_id
        flow = Flow(f"{call_id}/{media.value}", "unknown", media, QOS[media],
                    call.address, remote, bps, emergency=True)
        call.flows.add(flow.flow_id)
        self._core.open(flow)
        return flow.flow_id

    def answered(self, call_id: str) -> None:
        """Note that somebody has answered. Nothing about an emergency call depends on it."""
        call = self._emergency.get(call_id)
        if call and call.direct:
            return
        try:
            self._hub.post("/v1/voice/answered", {"call_id": call_id})
        except Exception:
            if call is None:
                raise

    def end_call(self, call_id: str) -> None:
        """End a call.

        If the Hub cannot end an emergency call, this client closes the flows itself, and the
        Hub hears of the end later. If the core does not close one, its error is raised, and
        the call can be ended again.
        """
        call = self._emergency.get(call_id)
        if call is None:
            self._hub.post("/v1/voice/end", {"call_id": call_id})
            return
        known = False
        try:
            # Also for a direct call: the Hub may have taken it, and only its answer was lost
            self._hub.post("/v1/voice/end", {"call_id": call_id})
            known = True
        except ValueError:
            pass  # The Hub does not know this call
        except Exception:
            self._later("/v1/voice/end", call_id)
        if call.direct or not known:
            for flow_id in sorted(call.flows):
                self._core.close(flow_id)
                call.flows.discard(flow_id)
        with self._lock:
            self._emergency.pop(call_id, None)

    def report_late(self) -> int:
        """Tell the Hub what it missed, oldest first. Return how many reports still wait."""
        while True:
            with self._lock:
                if not self._late:
                    return 0
                path, call_id = first = self._late[0]
            try:
                self._hub.post(path, {"call_id": call_id})
            except ValueError:
                pass  # Heard and refused, for example a call that the Hub does not know
            except Exception:
                return len(self._late)
            with self._lock:
                if self._late and self._late[0] == first:
                    self._late.popleft()

    def _go_direct(self, call_id: str, call: _Emergency) -> None:
        """Serve an emergency call without the Hub from now on."""
        with self._lock:
            first, call.direct = not call.direct, True
        if first:
            self._later("/v1/voice/late", call_id)

    def _later(self, path: str, call_id: str) -> None:
        """Note a report for the Hub, once."""
        with self._lock:
            if (path, call_id) not in self._late:
                self._late.append((path, call_id))
