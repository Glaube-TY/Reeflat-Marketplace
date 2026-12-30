from hashlib import sha256
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

manifest = json.loads(Path("plugin.json").read_bytes())
members = {name: Path(name).read_bytes() for name in manifest["files"]}


def write_archive(path, files, compression=ZIP_DEFLATED):
    declaration = {name: {"size": len(body), "sha256": sha256(body).hexdigest()} for name, body in files.items()}
    with ZipFile(path, "x", compression=compression) as output:
        for name, body in files.items():
            output.writestr(name, body)
        output.writestr("plugin.json", json.dumps({**manifest, "files": declaration}, ensure_ascii=False))


if manifest["runtime"] == "static":
    write_archive("compressed.zip", members)
    write_archive("traversal.zip", {**members, "../escape": b"x"})
else:
    oversized = {**members, manifest["entry"]: b" " * 1048577}
    write_archive("oversized-entry.zip", oversized, ZIP_STORED)
    write_archive("excessive-ratio.zip", oversized)
