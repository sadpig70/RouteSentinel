#!/usr/bin/env python3
"""RouteSentinel: robot telemetry trajectory deviation check, sandboxed detour path simulation,
and execution failure state rollback verification.

One question, answered deterministically (no network, no system clock, no AI call):
  For this robot telemetry trajectory, does the proposed detour plan clear compliance shape
  boundaries, and is the state safely restored on execution failure?

Reuses (recreate run 010): qonqrete (isolated sandbox execution and checkpoints),
agent-gate (command interception hooks and rollback checks), and shasta (shape-based compliance matching,
redesigned from cloud compliance to telemetry boundary shape audit).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any

VERDICTS = ("cleared", "intercepted", "rolledback")
BOUNDARY = "not a robot execution runtime, not a physical simulation engine, and not a localization database"

EXAMPLES: dict[str, dict[str, Any]] = {
    "cleared": {
        "state_id": "RS-CLEARED-01",
        "telemetry": [
            {"timestamp": 100, "x": 0.0, "y": 0.0, "status": "ok"},
            {"timestamp": 101, "x": 2.0, "y": 1.0, "status": "ok"},
            {"timestamp": 102, "x": 4.0, "y": 2.0, "status": "ok"}
        ],
        "shape": {
            "allowed_polygon": [[-10.0, -10.0], [10.0, -10.0], [10.0, 10.0], [-10.0, 10.0]],
            "allowed_ranges": {"min_z": 0.0, "max_z": 5.0}
        },
        "detour_plan": [
            {"cmd": "move", "x": 5.0, "y": 3.0},
            {"cmd": "move", "x": 6.0, "y": 4.0}
        ],
        "rollback_history": [
            {"timestamp": 100, "x": 0.0, "y": 0.0, "status": "ok"}
        ]
    },
    "intercepted": {
        "state_id": "RS-INTERCEPTED-02",
        "telemetry": [
            {"timestamp": 200, "x": 0.0, "y": 0.0, "status": "ok"},
            {"timestamp": 201, "x": 12.0, "y": 1.0, "status": "anomaly"}
        ],
        "shape": {
            "allowed_polygon": [[-5.0, -5.0], [5.0, -5.0], [5.0, 5.0], [-5.0, 5.0]],
            "allowed_ranges": {"min_z": 0.0, "max_z": 1.0}
        },
        "detour_plan": [
            {"cmd": "move", "x": 15.0, "y": 2.0}
        ],
        "rollback_history": []
    },
    "rolledback": {
        "state_id": "RS-ROLLEDBACK-03",
        "telemetry": [
            {"timestamp": 300, "x": 0.0, "y": 0.0, "status": "ok"},
            {"timestamp": 301, "x": 12.0, "y": 2.0, "status": "anomaly"}
        ],
        "shape": {
            "allowed_polygon": [[-5.0, -5.0], [5.0, -5.0], [5.0, 5.0], [-5.0, 5.0]],
            "allowed_ranges": {"min_z": 0.0, "max_z": 1.0}
        },
        "detour_plan": [
            {"cmd": "move", "x": 8.0, "y": 2.0}
        ],
        "rollback_history": [
            {"timestamp": 300, "x": 0.0, "y": 0.0, "status": "ok"}
        ]
    }
}


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def is_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _to_float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _to_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def point_in_polygon(x: float, y: float, polygon: list[list[float]]) -> bool:
    if not polygon:
        return True
    inside = False
    n = len(polygon)
    p1x, p1y = polygon[0]
    for i in range(n + 1):
        p2x, p2y = polygon[i % n]
        if y > min(p1y, p2y):
            if y <= max(p1y, p2y):
                if x <= max(p1x, p2x):
                    if p1y != p2y:
                        xints = (y - p1y) * (p2x - p1x) / (p2y - p1y) + p1x
                    if p1x == p2x or x <= xints:
                        inside = not inside
        p1x, p1y = p2x, p2y
    return inside


def normalize_state(state_obj: dict[str, Any]) -> dict[str, Any]:
    normalized = copy.deepcopy(state_obj)
    normalized.setdefault("state_id", "unknown")
    normalized["state_id"] = str(normalized["state_id"])

    telemetry = []
    for raw in _list(normalized.get("telemetry")):
        tel = _dict(raw)
        telemetry.append({
            "timestamp": _to_int(tel.get("timestamp", 0)),
            "x": _to_float(tel.get("x", 0.0)),
            "y": _to_float(tel.get("y", 0.0)),
            "status": str(tel.get("status", "ok"))
        })
    normalized["telemetry"] = telemetry

    shape = _dict(normalized.get("shape"))
    allowed_polygon = []
    for raw_pt in _list(shape.get("allowed_polygon")):
        pt = _list(raw_pt)
        if len(pt) >= 2:
            allowed_polygon.append([_to_float(pt[0]), _to_float(pt[1])])
    shape["allowed_polygon"] = allowed_polygon
    
    allowed_ranges = _dict(shape.get("allowed_ranges"))
    shape["allowed_ranges"] = {
        "min_z": _to_float(allowed_ranges.get("min_z", 0.0)),
        "max_z": _to_float(allowed_ranges.get("max_z", 1.0))
    }
    normalized["shape"] = shape

    detour_plan = []
    for raw_briq in _list(normalized.get("detour_plan")):
        briq = _dict(raw_briq)
        detour_plan.append({
            "cmd": str(briq.get("cmd", "")),
            "x": _to_float(briq.get("x", 0.0)),
            "y": _to_float(briq.get("y", 0.0))
        })
    normalized["detour_plan"] = detour_plan

    rollback_history = []
    for raw_rb in _list(normalized.get("rollback_history")):
        rb = _dict(raw_rb)
        rollback_history.append({
            "timestamp": _to_int(rb.get("timestamp", 0)),
            "x": _to_float(rb.get("x", 0.0)),
            "y": _to_float(rb.get("y", 0.0)),
            "status": str(rb.get("status", "ok"))
        })
    normalized["rollback_history"] = rollback_history

    return normalized


def diagnose_telemetry(state_obj: dict[str, Any]) -> bool:
    """Diagnose if telemetry has anomaly (coordinates drift or status failure)."""
    telemetry = state_obj["telemetry"]
    if not telemetry:
        return True
    
    # Check if last status is not "ok"
    if telemetry[-1]["status"] != "ok":
        return True
    
    # Check Euclidean distance drift (> 10.0) between adjacent steps
    for i in range(1, len(telemetry)):
        dx = telemetry[i]["x"] - telemetry[i-1]["x"]
        dy = telemetry[i]["y"] - telemetry[i-1]["y"]
        dist = math.sqrt(dx*dx + dy*dy)
        if dist > 10.0:
            return True
            
    return False


def simulate_detour(state_obj: dict[str, Any], anomaly: bool) -> list[dict[str, float]]:
    """qonqrete simulation of detour plan commands."""
    trajectory: list[dict[str, float]] = []
    telemetry = state_obj["telemetry"]
    
    # Start simulation from the last telemetry point
    if telemetry:
        curr_x = telemetry[-1]["x"]
        curr_y = telemetry[-1]["y"]
    else:
        curr_x, curr_y = 0.0, 0.0

    # If telemetry is normal and plan is empty, stay put
    if not anomaly and not state_obj["detour_plan"]:
        return [{"x": curr_x, "y": curr_y}]

    for briq in state_obj["detour_plan"]:
        if briq["cmd"] == "move":
            curr_x = briq["x"]
            curr_y = briq["y"]
            trajectory.append({"x": curr_x, "y": curr_y})
        elif briq["cmd"] == "pause":
            trajectory.append({"x": curr_x, "y": curr_y})
            
    return trajectory


def check_compliance_shape(state_obj: dict[str, Any], trajectory: list[dict[str, float]]) -> list[dict[str, Any]]:
    """shasta shape compliance checking."""
    violations = []
    polygon = state_obj["shape"]["allowed_polygon"]
    
    for i, pt in enumerate(trajectory):
        x, y = pt["x"], pt["y"]
        if polygon and not point_in_polygon(x, y, polygon):
            violations.append({
                "index": i,
                "x": x,
                "y": y,
                "reason": "point lies outside allowed_polygon boundaries"
            })
    return violations


def execute_rollback(state_obj: dict[str, Any], anomaly: bool, violations: list[Any]) -> dict[str, Any]:
    """agent-gate rollback to pre-anomaly checkpoint."""
    # Rollback is triggered when anomaly is found or detour violates shape boundaries
    needs_rollback = anomaly or len(violations) > 0
    if not needs_rollback:
        return {"status": "skipped", "reason": "no anomaly or violations detected"}

    history = state_obj["rollback_history"]
    if not history:
        return {"status": "failed", "reason": "rollback history is empty"}

    # Restore state to the most recent stable checkpoint (last element of rollback_history)
    checkpoint = history[-1]
    return {
        "status": "restored",
        "checkpoint": checkpoint,
        "x": checkpoint["x"],
        "y": checkpoint["y"]
    }


def ok_check(score: float = 1.0) -> dict[str, Any]:
    return {"hard_fail": False, "warnings": [], "reasons": [], "score": score}


def check_trajectory(state_obj: dict[str, Any], trajectory: list[dict[str, float]], violations: list[Any]) -> dict[str, Any]:
    result = ok_check()
    if not trajectory:
        result["warnings"].append("trajectory simulation path is empty")
    if violations:
        result["hard_fail"] = True
        for v in violations:
            result["reasons"].append(f"trajectory step {v['index']} violation at ({v['x']}, {v['y']}): {v['reason']}")
    result["score"] = 0.0 if result["hard_fail"] else 0.8 if result["warnings"] else 1.0
    return result


def check_detour_plan(state_obj: dict[str, Any], trajectory: list[dict[str, float]]) -> dict[str, Any]:
    result = ok_check()
    if not state_obj["detour_plan"]:
        result["warnings"].append("no detour plan provided")
    result["score"] = 0.7 if result["warnings"] else 1.0
    return result


def check_rollback(state_obj: dict[str, Any], rollback_result: dict[str, Any]) -> dict[str, Any]:
    result = ok_check()
    status = rollback_result["status"]
    if status == "failed":
        result["hard_fail"] = True
        result["reasons"].append(f"rollback restoration failed: {rollback_result['reason']}")
    elif status == "restored":
        checkpoint = rollback_result["checkpoint"]
        if checkpoint["status"] != "ok":
            result["warnings"].append(f"restored checkpoint has unsafe status '{checkpoint['status']}'")
    result["score"] = 0.0 if result["hard_fail"] else 0.6 if result["warnings"] else 1.0
    return result


def check_telemetry(state_obj: dict[str, Any]) -> dict[str, Any]:
    result = ok_check()
    telemetry = state_obj["telemetry"]
    if not telemetry:
        result["hard_fail"] = True
        result["reasons"].append("telemetry data is empty")
    else:
        for i, tel in enumerate(telemetry):
            if tel["status"] == "error":
                result["warnings"].append(f"telemetry step {i} has error state status")
    result["score"] = 0.0 if result["hard_fail"] else 0.8 if result["warnings"] else 1.0
    return result


def reduce_verdict(checks: dict[str, dict[str, Any]]) -> str:
    # If telemetry or trajectory fails and rollback failed -> intercepted
    # If checks fail but rollback succeeded -> rolledback
    # If no checks fail -> cleared
    
    has_hard_fail = any(check["hard_fail"] for check in checks.values())
    rollback_failed = checks["rollback"]["hard_fail"]
    
    if has_hard_fail:
        if rollback_failed:
            return "intercepted"
        else:
            return "rolledback"
            
    if checks["rollback"]["score"] < 1.0:
        return "rolledback"
        
    return "cleared"


def flatten_reasons(checks: dict[str, dict[str, Any]]) -> list[str]:
    reasons: list[str] = []
    for channel, check in checks.items():
        for reason in check["reasons"]:
            reasons.append(f"{channel}: {reason}")
        for warning in check["warnings"]:
            reasons.append(f"{channel}: {warning}")
    return reasons


def commitments(state_obj: dict[str, Any], verdict: dict[str, Any]) -> dict[str, str]:
    input_blob = canonical_json(state_obj)
    verdict_blob = canonical_json({k: v for k, v in verdict.items() if k not in {"commitments", "ledger_entry"}})
    return {
        "input_sha256": sha256_text(input_blob),
        "verdict_sha256": sha256_text(verdict_blob),
        "combined_sha256": sha256_text(input_blob + verdict_blob),
    }


def evaluate(state_obj: dict[str, Any]) -> dict[str, Any]:
    normalized = normalize_state(state_obj)
    anomaly = diagnose_telemetry(normalized)
    trajectory = simulate_detour(normalized, anomaly)
    violations = check_compliance_shape(normalized, trajectory)
    rollback_result = execute_rollback(normalized, anomaly, violations)

    checks = {
        "trajectory": check_trajectory(normalized, trajectory, violations),
        "detour_plan": check_detour_plan(normalized, trajectory),
        "rollback": check_rollback(normalized, rollback_result),
        "telemetry": check_telemetry(normalized),
    }
    verdict = reduce_verdict(checks)
    
    result = {
        "state_id": normalized["state_id"],
        "verdict": verdict,
        "anomaly_detected": anomaly,
        "trajectory": trajectory,
        "violations": violations,
        "rollback_restoration": {
            "status": rollback_result["status"],
            "x": rollback_result.get("x"),
            "y": rollback_result.get("y")
        },
        "reasons": flatten_reasons(checks),
        "component_scores": {name: check["score"] for name, check in checks.items()},
        "boundary": BOUNDARY,
    }
    if not result["reasons"]:
        result["reasons"].append("all telemetry shape check and sandbox simulation channels agree")
    result["commitments"] = commitments(normalized, result)
    return result


def read_ledger(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    entries = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(f"ledger line {line_number} is not valid JSON") from exc
    return entries


def ledger_entry_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_sha256"}
    return sha256_text(canonical_json(body))


def append_ledger(path: Path, result: dict[str, Any]) -> dict[str, Any]:
    entries = read_ledger(path)
    previous = entries[-1]["entry_sha256"] if entries else ""
    entry = {
        "index": len(entries) + 1,
        "previous_entry_sha256": previous,
        "state_id": result["state_id"],
        "verdict": result["verdict"],
        "anomaly_detected": result["anomaly_detected"],
        "rollback_status": result["rollback_restoration"]["status"],
        "commitments": result["commitments"],
    }
    entry["entry_sha256"] = ledger_entry_hash(entry)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(canonical_json(entry) + "\n")
    return entry


def verify_ledger(path: Path) -> dict[str, Any]:
    entries = read_ledger(path)
    reasons: list[str] = []
    previous = ""
    for expected_index, entry in enumerate(entries, start=1):
        if entry.get("index") != expected_index:
            reasons.append(f"entry {expected_index} has wrong index {entry.get('index')}")
        if entry.get("previous_entry_sha256") != previous:
            reasons.append(f"entry {expected_index} previous hash mismatch")
        stored_hash = entry.get("entry_sha256")
        actual_hash = ledger_entry_hash(entry)
        if stored_hash != actual_hash:
            reasons.append(f"entry {expected_index} hash mismatch")
        previous = stored_hash or ""
    return {
        "ledger": str(path),
        "entries": len(entries),
        "valid": not reasons,
        "reasons": reasons or ["ledger hash chain is valid"],
    }


def markdown_report(state_obj: dict[str, Any]) -> str:
    normalized = normalize_state(state_obj)
    result = evaluate(normalized)
    lines = [
        f"# RouteSentinel Report: {result['state_id']}",
        "",
        f"- verdict: **{result['verdict']}**",
        f"- anomaly_detected: {result['anomaly_detected']}",
        f"- rollback_status: {result['rollback_restoration']['status']}",
        "",
        "## Channels",
    ]
    for name, score in result["component_scores"].items():
        lines.append(f"- {name}: {score:.2f}")
    lines.extend(["", "## Trajectory (simulated path)"])
    if result["trajectory"]:
        for i, pt in enumerate(result["trajectory"]):
            lines.append(f"- step {i}: ({pt['x']:.2f}, {pt['y']:.2f})")
    else:
        lines.append("- (none simulated)")
        
    if result["violations"]:
        lines.extend(["", "## Violations"])
        lines.extend(f"- step {v['index']}: ({v['x']:.2f}, {v['y']:.2f}) - {v['reason']}" for v in result["violations"])
        
    lines.extend(["", "## Reasons"])
    lines.extend(f"- {reason}" for reason in result["reasons"])
    lines.extend(
        [
            "",
            "## Commitments",
            f"- input_sha256: `{result['commitments']['input_sha256']}`",
            f"- verdict_sha256: `{result['commitments']['verdict_sha256']}`",
            f"- combined_sha256: `{result['commitments']['combined_sha256']}`",
            "",
            "## Boundary",
            f"> {result['boundary']}",
        ]
    )
    return "\n".join(lines) + "\n"


def ledger_report(path: Path) -> str:
    result = verify_ledger(path)
    lines = [
        f"# RouteSentinel Ledger Report: {path}",
        "",
        f"- entries: {result['entries']}",
        f"- valid: **{str(result['valid']).lower()}**",
        "",
        "## Reasons",
    ]
    lines.extend(f"- {reason}" for reason in result["reasons"])
    return "\n".join(lines) + "\n"


def load_json(path: str) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def cmd_sample(args: argparse.Namespace) -> int:
    if args.write:
        out_dir = Path(args.write)
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, state_obj in EXAMPLES.items():
            (out_dir / f"{name}.json").write_text(
                json.dumps(state_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
    print(json.dumps(EXAMPLES, indent=2, ensure_ascii=False))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    state_obj = load_json(args.input)
    result = evaluate(state_obj)
    if args.ledger:
        result["ledger_entry"] = append_ledger(Path(args.ledger), result)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    if args.ledger and not args.input:
        print(ledger_report(Path(args.ledger)), end="")
        return 0
    if not args.input:
        raise SystemExit("report requires <input> unless --ledger is supplied")
    state_obj = load_json(args.input)
    print(markdown_report(state_obj), end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="route_sentinel")
    sub = parser.add_subparsers(dest="command", required=True)

    sample = sub.add_parser("sample", help="emit cleared/intercepted/rolledback example states")
    sample.add_argument("--write", help="write examples into this directory")
    sample.set_defaults(func=cmd_sample)

    run = sub.add_parser("run", help="emit machine JSON verdict")
    run.add_argument("input", help="input JSON robot state")
    run.add_argument("--ledger", help="append result to a JSONL checkpoint ledger")
    run.set_defaults(func=cmd_run)

    report = sub.add_parser("report", help="emit Markdown report or verify ledger")
    report.add_argument("input", nargs="?", help="input JSON robot state")
    report.add_argument("--ledger", help="verify a JSONL checkpoint ledger")
    report.set_defaults(func=cmd_report)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
