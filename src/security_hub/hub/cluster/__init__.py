#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Hubs on several hosts, of which one is active.

- ``log_file.py``: one copy of the audit log, with an index.
- ``keeper.py``: a program on a host of its own that stores a copy and grants the active place.
- ``seat.py``: the Hub's side: win the place, keep it, and store each record on most keepers.
- ``state.py``: blocked devices, failures, and revoked grants, read from the log.
- ``hub.py``: a Hub that waits, takes over, and steps down.

The design and its limits are in ``docs/design/several-hubs.md``.
"""
