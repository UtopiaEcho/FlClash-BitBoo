import sys
import zipfile
from pathlib import Path

orig_apk = Path(sys.argv[1])
new_so = Path(sys.argv[2])
out_unsigned_apk = Path(sys.argv[3])

so_bytes = new_so.read_bytes()
target_entry = "lib/arm64-v8a/libclash.so"
replaced = False

with zipfile.ZipFile(orig_apk, "r") as zin, zipfile.ZipFile(out_unsigned_apk, "w") as zout:
    for info in zin.infolist():
        name = info.filename
        # Strip old APK v1 signature files so apksigner can cleanly re-sign
        if name.startswith("META-INF/") and (
            name.endswith((".SF", ".RSA", ".DSA", ".EC")) or name == "META-INF/MANIFEST.MF"
        ):
            continue
        if name == target_entry:
            new_info = zipfile.ZipInfo(target_entry, date_time=info.date_time)
            new_info.compress_type = zipfile.ZIP_STORED  # Required for extractNativeLibs=false + 4KB alignment
            new_info.external_attr = info.external_attr
            zout.writestr(new_info, so_bytes)
            replaced = True
        else:
            data = zin.read(name)
            new_info = zipfile.ZipInfo(name, date_time=info.date_time)
            new_info.compress_type = info.compress_type
            new_info.external_attr = info.external_attr
            zout.writestr(new_info, data)

if not replaced:
    raise SystemExit(f"ERROR: {target_entry} not found inside {orig_apk}")

print(f"Repacked {out_unsigned_apk} (replaced {target_entry} with {len(so_bytes)} bytes, ZIP_STORED)")
