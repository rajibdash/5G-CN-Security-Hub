#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Defensive AI components for the 5G Security Hub design.

The folders, from the device to the evidence:

- ``clearance``: a device proves who it is and that it behaves normally.
- ``hub``: decides about access, watches the network functions, and records everything.
- ``agents``: AI agents that advise people, and the rules that limit them.
- ``ml``: the models that measure what is unusual.
- ``simulation``: shows what happens to packets with and without integrity protection.

``checks``, ``files``, ``keys``, ``models``, and ``storage`` are used by all of them.
"""

from .models import NetworkEvent

__all__ = ["NetworkEvent"]
