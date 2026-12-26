"""VM transport for the bounded native trace selector."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from .live import resolve_mncs_vm

PRODUCT = "028612818e68e83c9cd141c8fba266bf0c1e0d60d293a355572c54a557f3b96b"
SOURCE = "e3c9f8b9962151306c88f5b6ba224e8a9444cc04cdecd88ca25e5f6ff560230d"


def select_events(events, kind, operation, start, limit, complete, truncated):
    if len(events) > 1024 or not 1 <= limit <= 512:
        raise ValueError("native trace selection supports 1024 input and 512 output events")
    if kind == "" or operation == "":
        raise ValueError("native trace filters must be nonempty")
    root = Path(__file__).resolve().parent
    source = root.parent / "native/mncs/debug/trace_selection.mncs"
    if source.exists() and hashlib.sha256(source.read_bytes()).hexdigest() != SOURCE:
        raise ValueError("trace selector source changed, regenerate the product")
    raw = (root / "trace_selection.artifact.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != PRODUCT:
        raise ValueError("trace selector artifact mismatch")
    facts = []
    for event in events:
        flags = 0
        if isinstance(event, dict):
            loc = event.get("location")
            runtime = loc.get("runtime") if isinstance(loc, dict) else None
            payload = event.get("payload")
            flags = 1
            if event.get("kind") == kind:
                flags |= 2
            if isinstance(runtime, dict) and runtime.get("operation") == operation:
                flags |= 4
            if isinstance(payload, dict) and payload.get("operation_identity") == operation:
                flags |= 8
            if start is None or event.get("sequence", 0) >= start:
                flags |= 16
        facts.append({"byte": {"value": flags}})

    def flag(value):
        return {"boolean": {"value": bool(value)}}

    args = [{"sequence": {"values": facts}}, flag(kind), flag(operation), flag(start is not None),
            {"integer": {"type": {"signed": False, "bits": 64}, "value": limit}},
            flag(complete), flag(truncated)]
    with tempfile.TemporaryDirectory() as tmp:
        request = Path(tmp) / "arguments.json"
        product = Path(tmp) / "selector.json"
        request.write_text(json.dumps(args))
        product.write_bytes(raw)
        result = json.loads(subprocess.check_output([
            resolve_mncs_vm(), "run", "--artifact", product, "--args", request,
            "--callable", "mncs.debug.trace_selection::select_events",
        ], timeout=30))
    if result["outcome"]["kind"] != "completed":
        raise ValueError("native trace selection incomplete")
    record = result["record"]
    if record["artifact_id"] != json.loads(raw)["artifact_id"]:
        raise ValueError("wrong trace selector identity")
    fields = dict(record["returned"][0]["Record"]["fields"])
    count = fields["count"]["Integer"]["value"]
    indices = fields["indices"]["Sequence"]["elements"]
    if not 0 <= count <= min(limit, len(indices)):
        raise ValueError("invalid native trace count")
    selected = [events[idx["Integer"]["value"]] for idx in indices[:count]]
    return selected, fields["truncated"]["Boolean"], fields["complete"]["Boolean"]
