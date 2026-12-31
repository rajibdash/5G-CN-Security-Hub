#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Task-property-based inference placement policy.

Analysis inside a network function answers quickly, but takes computing power from it. This
policy decides between that and a shared place. ``intent.py`` puts the choice in its plan.
"""

from security_hub.models import (
    ComputeClass,
    DeadlineClass,
    Intent,
    IntentScope,
    Placement,
)


class PlacementPolicy:
    """Select local or shared inference using task properties, not a fixed latency."""

    def select(self, intent: Intent) -> Placement:
        """Run a task inside the network function only if it is local, urgent, and small
        enough. Everything else goes to the separate AI subsystem.
        """
        if (
            intent.scope is IntentScope.LOCAL_NF
            and intent.deadline is DeadlineClass.SHORT
            and intent.requires_current_nf_context
            and intent.compute is ComputeClass.SUFFICIENT
        ):
            return Placement(
                "nf_local",
                "short-deadline task has current NF context and sufficient local compute",
            )
        return Placement(
            "separate_ai_subsystem",
            "task scope, deadline, context location, or compute favors shared processing",
        )
