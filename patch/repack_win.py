import hashlib
import json
import sys
import zipfile
from pathlib import Path

orig_zip = Path(sys.argv[1])
new_core = Path(sys.argv[2])
out_zip = Path(sys.argv[3])

core_bytes = new_core.read_bytes()
core_sha256 = hashlib.sha256(core_bytes).hexdigest()
manifest_bytes = json.dumps({"coreSha256": core_sha256}, separators=(",", ":")).encode("utf-8")

replaced_core = False
replaced_manifest = False

with zipfile.ZipFile(orig_zip, "r") as zin, zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zout:
    for info in zin.infolist():
        name = info.filename
        base = name.rsplit("/", 1)[-1]
        if base == "FlClashCore.exe":
            zout.writestr(info, core_bytes)
            replaced_core = True
        elif base == "manifest.json":
            zout.writestr(info, manifest_bytes)
            replaced_manifest = True
        else:
            zout.writestr(info, zin.read(name))

if not replaced_core:
    raise SystemExit(f"ERROR: FlClashCore.exe not found inside {orig_zip}")

# Also write standalone manifest.json next to new_core for direct drop-in replacement
(new_core.parent / "manifest.json").write_bytes(manifest_bytes)
print(f"Repacked {out_zip} (coreSha256={core_sha256}, manifest_updated={replaced_manifest})")
