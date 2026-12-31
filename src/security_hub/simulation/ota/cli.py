"""
Author: Rajib Dash
Description: Command-line entry point for the OTA packet-model simulation.

The command ``security-hub-run-ota``: read a scenario, run it with ``runner.py``, save the
report, and let the agent in ``agents/analysis/ota_simulation.py`` comment on it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from security_hub.agents.analysis.ota_simulation import OtaSimulationAnalysisAgent
from security_hub.files import command, read_json_object
from security_hub.ml.ota_detector import PRETRAINED_MODEL, OtaSimulationDetector
from security_hub.simulation.ota.adapters import PrivateContext
from security_hub.simulation.ota.config import load_scenario_json
from security_hub.simulation.ota.outcomes import validate_run_id
from security_hub.simulation.ota.reporting import (
    LocalJsonlSink,
    persist_and_export,
    persist_failure,
)
from security_hub.simulation.ota.runner import (
    ExperimentCancelled,
    ExperimentRunError,
    ExperimentRunner,
)


@command
def main() -> None:
    """Run one scenario, save and export the report, and print a summary as JSON."""
    parser = argparse.ArgumentParser(
        description="Run an isolated synthetic OTA packet-model scenario."
    )
    parser.add_argument("scenario", help="versioned JSON scenario")
    parser.add_argument(
        "--output-dir", default="artifacts/ota", help="restricted local output directory"
    )
    parser.add_argument("--run-id", help="optional deterministic run identifier")
    parser.add_argument(
        "--context-file",
        help="JSON file with hex-encoded lab-only cipher, integrity, and shuffle keys, "
        "plus an application key for cipher_app_auth",
    )
    parser.add_argument(
        "--demo-context",
        action="store_true",
        help="use fixed non-secret arithmetic fixture keys; never use for RF/OAI work",
    )
    parser.add_argument(
        "--model",
        default=str(PRETRAINED_MODEL),
        help="validated OTA simulation model artifact (default: the packaged model)",
    )
    parser.add_argument(
        "--no-pacing",
        action="store_true",
        help="run immediately while reporting that timing is not load evidence",
    )
    parser.add_argument(
        "--algorithms",
        choices=("model", "nr-aes"),
        default="model",
        help="stand-in algorithms (default), or the real 128-NEA2 and 128-NIA2, which "
        "need the clearance extra",
    )
    args = parser.parse_args()
    if bool(args.context_file) == args.demo_context:
        parser.error("provide exactly one of --context-file or --demo-context")

    # Check every input first, so that a long run is not lost to a bad argument
    if args.run_id is not None:
        report_file = Path(args.output_dir) / f"{validate_run_id(args.run_id)}.json"
        if report_file.exists():
            raise FileExistsError(f"{report_file} already exists; use another run id")
    agent = OtaSimulationAnalysisAgent(OtaSimulationDetector.load(args.model))
    scenario = load_scenario_json(args.scenario)
    context = (
        _load_context(args.context_file)
        if args.context_file
        else demo_context(scenario.protection.private_context_ref)
    )
    adapter = None
    if args.algorithms == "nr-aes":
        try:
            from security_hub.simulation.ota.nr_aes import NrAesAdapter
        except ModuleNotFoundError as error:
            if error.name != "cryptography":
                raise
            parser.error("--algorithms nr-aes needs the clearance extra")
        adapter = NrAesAdapter()
    try:
        report = ExperimentRunner(adapter).run(
            scenario,
            context,
            run_id=args.run_id,
            enforce_pacing=not args.no_pacing,
        )
    except ExperimentRunError as error:
        path = persist_failure(error.failure_record, args.output_dir)
        print(json.dumps({**error.failure_record, "report_path": str(path)}, sort_keys=True))
        raise SystemExit(130 if isinstance(error, ExperimentCancelled) else 1) from error
    export = persist_and_export(
        report,
        args.output_dir,
        LocalJsonlSink(Path(args.output_dir) / "hub-events.jsonl"),
    )
    if report.metrics["actually_injected_packets"]:
        assessment = agent.analyze(report.to_mapping())
        advisory: dict[str, object] = {
            "anomaly": assessment.anomaly,
            "unauthenticated": assessment.unauthenticated,
            "score": assessment.score,
            "threshold": assessment.threshold,
            "recommendation": assessment.recommendation,
            "executable": assessment.executable,
        }
    else:
        advisory = {
            "anomaly": None,
            "unauthenticated": None,
            "score": None,
            "threshold": agent.threshold,
            "recommendation": (
                "Not assessed: the model applies only to runs with injected packets."
            ),
            "executable": False,
        }
    print(
        json.dumps(
            {
                "run_id": report.run_id,
                "state": report.state,
                "tier": report.tier,
                "algorithms": args.algorithms,
                "metrics": report.metrics,
                "export": export,
                "advisory_assessment": advisory,
            },
            sort_keys=True,
        )
    )
    if export["state"] != "published":
        raise SystemExit(1)


def _load_context(path: str) -> PrivateContext:
    """Read the session keys from a file. An unknown field is refused."""
    value = read_json_object(path)
    if set(value) - {"application_key_hex"} != {
        "cipher_key_hex",
        "integrity_key_hex",
        "shuffle_key_hex",
        "context_ref",
    }:
        raise ValueError("private context file has an unknown or incomplete schema")
    if not all(isinstance(item, str) for item in value.values()):
        raise ValueError("private context values must be text")
    return PrivateContext(
        bytes.fromhex(value["cipher_key_hex"]),
        bytes.fromhex(value["integrity_key_hex"]),
        bytes.fromhex(value["shuffle_key_hex"]),
        str(value["context_ref"]),
        bytes.fromhex(value["application_key_hex"])
        if "application_key_hex" in value
        else None,
    )


def demo_context(context_ref: str) -> PrivateContext:
    """Return fixed, public keys for demonstrations. They protect nothing."""
    def key(label: bytes) -> bytes:
        return hashlib.sha256(b"non-secret-packet-model-demo-v1:" + label).digest()

    return PrivateContext(
        key(b"cipher"),
        key(b"integrity"),
        key(b"shuffle"),
        context_ref,
        key(b"application"),
    )


if __name__ == "__main__":
    main()
