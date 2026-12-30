#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: AI agents on a device, and the kernel filter that holds them back.

``on_device`` has both sides: the gateway in the network decides, and the bootstrap agent
on the device carries the decision out. ``socket_filter`` passes it to the eBPF program in
``bpf/ps_domain_filter.bpf.c``. The network's decision is the one that counts, because a
compromised device can skip its own checks.
"""
