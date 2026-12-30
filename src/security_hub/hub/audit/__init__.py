#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Proof of what the Hub decided.

``audit_log`` chains the records, so that a changed or missing one is noticed. ``witness``
keeps the newest hash on another host, because whoever controls the Hub's own host could
write a new chain. Every other folder of the Hub records its decisions here before it
grants anything.
"""
