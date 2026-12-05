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

# Read original coreSha256 from upstream manifest.json inside orig_zip
old_core_sha256 = None
with zipfile.ZipFile(orig_zip, "r") as zin:
    for info in zin.infolist():
        if info.filename.rsplit("/", 1)[-1] == "manifest.json":
            old_core_sha256 = json.loads(zin.read(info).decode("utf-8")).get("coreSha256", "").lower()
            break

if not old_core_sha256 or len(old_core_sha256) != 64:
    raise SystemExit(f"ERROR: Could not read valid 64-char old coreSha256 from {orig_zip}")

old_sha_bytes = old_core_sha256.encode("ascii")
new_sha_bytes = core_sha256.encode("ascii")

replaced_core = False
replaced_manifest = False
patched_helper = False
patched_helper_bytes = None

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
        elif base == "FlClashHelperService.exe":
            helper_bytes = zin.read(name)
            cnt = helper_bytes.count(old_sha_bytes)
            if cnt != 1:
                raise SystemExit(f"ERROR: Expected 1 occurrence of old coreSha256 in FlClashHelperService.exe, found {cnt}")
            patched_helper_bytes = helper_bytes.replace(old_sha_bytes, new_sha_bytes, 1)
            zout.writestr(info, patched_helper_bytes)
            patched_helper = True
        else:
            zout.writestr(info, zin.read(name))

if not replaced_core or not patched_helper:
    raise SystemExit(f"ERROR: Missing required files in {orig_zip} (core={replaced_core}, helper={patched_helper})")

# Also write standalone manifest.json and patched FlClashHelperService.exe next to new_core
(new_core.parent / "manifest.json").write_bytes(manifest_bytes)
(new_core.parent / "FlClashHelperService.exe").write_bytes(patched_helper_bytes)
print(f"Repacked {out_zip} (old_sha={old_core_sha256[:12]}.. -> new_sha={core_sha256[:12]}.., helper_patched=True, manifest_updated={replaced_manifest})")
