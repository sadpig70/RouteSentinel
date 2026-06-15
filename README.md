<p align="center">
  <img src="assets/RouteSentinel_hero.png" alt="RouteSentinel robot detour and rollback guard banner" width="100%">
</p>

# RouteSentinel

RouteSentinel is an edge robotics control evaluation engine that checks robot telemetry trajectory deviations, simulates detour plans in a sandboxed logical pipeline, and verifies fallback rollbacks.

## One Question
> For this robot telemetry trajectory, does the proposed detour plan clear compliance shape boundaries, and is the state safely restored on execution failure?

## 3 Verdict Scheme
- **`cleared`**: Telemetry sequence is normal, or the detour plan simulated within the sandbox successfully avoids allowed_polygon boundary violations, requiring no fallback.
- **`intercepted`**: Telemetry anomaly is detected and either the detour plan violates boundaries or the sandbox simulation fails, with rollback failing to restore state.
- **`rolledback`**: Telemetry anomaly occurs, detour execution fails or violates boundary rules, but the system successfully restores the robot's state to the last stable checkpoint using the rollback history.

## Usage
Evaluate a robot state JSON file:
```bash
python route_sentinel.py run input.json --ledger ledger.jsonl
```

Verify ledger integrity:
```bash
python route_sentinel.py report --ledger ledger.jsonl
```

Generate Markdown report:
```bash
python route_sentinel.py report input.json
```

Generate sample files:
```bash
python route_sentinel.py sample --write examples/
```

## Input Shape
```json
{
  "state_id": "string",
  "telemetry": [
    {"timestamp": int, "x": float, "y": float, "status": "string"}
  ],
  "shape": {
    "allowed_polygon": [[float, float], ...],
    "allowed_ranges": {"min_z": float, "max_z": float}
  },
  "detour_plan": [
    {"cmd": "move|pause", "x": float, "y": float}
  ],
  "rollback_history": [
    {"timestamp": int, "x": float, "y": float, "status": "string"}
  ]
}
```

## Boundary
> This is not a robot execution runtime, not a physical simulation engine, and not a localization database.

## Provenance
- Recreate Run: `010-route-sentinel`
- Source Basis: `_workspace/source_integrated.md` (§5 under-represented Sensing/Control axes)
- Reused Parts: qonqrete (sandbox/checkpoints), agent-gate (rollback checks), shasta (compliance shape matching)

## License
MIT License
