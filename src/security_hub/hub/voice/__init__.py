#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Protection of voice calls over 5G (VoNR), and of the same service over 6G.

Voice over 5G is not a function of the core itself. The IP Multimedia Subsystem (IMS) sets up
the call, and its proxy, the P-CSCF, asks the policy function for a flow with a guaranteed bit
rate. ``guard.py`` stands between the two and checks each request. ``traffic.py`` judges the
traffic of a flow by counters that a UPF can report.

For 6G no specification exists yet. The study TR 23.801-01 V0.11.0 (clause 7.1.12) agreed on
principles only: the same IMS, the same kind of flow, and the same question from the P-CSCF.
The guard needs nothing beyond these, so it treats 6G as one more access. That is a
preparation, not support for a 6G network, because none exists to test with.
"""
