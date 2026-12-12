"""Download the pinned public Super BF16 files and check each object before use."""

import hashlib
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import urlopen

from super_trial import BASE, MODEL, REVISION, ROOT, tensor_map


def download(entry):
    name = entry["rfilename"]
    if Path(name).name != name or ".." in name:
        raise ValueError("Unexpected Hub filename")
    target = BASE / name
    pending = target.with_suffix(target.suffix + ".pending")
    size = entry["size"]
    lfs = entry.get("lfs")
    expected = lfs["sha256"] if lfs else entry["blobId"]
    url = f"https://huggingface.co/{MODEL}/resolve/{REVISION}/{name}"
    for attempt in range(6):
        digest = hashlib.sha256() if lfs else hashlib.sha1(f"blob {size}\0".encode())
        try:
            if target.exists():
                with target.open("rb") as stream:
                    while chunk := stream.read(4 << 20):
                        digest.update(chunk)
                if target.stat().st_size != size or digest.hexdigest() != expected:
                    raise ValueError(f"Existing base file differs from the pinned release: {name}")
                return
            with urlopen(url, timeout=140) as response, pending.open("wb") as stream:
                while chunk := response.read(4 << 20):
                    digest.update(chunk)
                    stream.write(chunk)
                if stream.tell() != size or digest.hexdigest() != expected:
                    raise OSError("Download differs from the pinned release")
            pending.replace(target)
            sys.stdout.write(f"Verified {name}\n")
            return
        except OSError:
            if attempt == 5:
                raise RuntimeError(f"Unable to cache {name}") from None
            time.sleep(2**attempt)


def cache():
    with urlopen(f"https://huggingface.co/api/models/{MODEL}/revision/{REVISION}?blobs=true", timeout=60) as response:
        metadata = json.load(response)
    if metadata["sha"] != REVISION or metadata["id"] != MODEL:
        raise ValueError("Unexpected Hub revision")
    entries = [
        item for item in metadata["siblings"] if item["rfilename"].endswith((".safetensors", ".json", ".py", ".jinja"))
    ]
    BASE.mkdir(exist_ok=True)
    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(download, entries))
    keys = tensor_map(BASE)
    shards = sum(item["rfilename"].endswith(".safetensors") for item in entries)
    if len(keys) != 43079 or shards != 64:
        raise ValueError("Incomplete pinned base")
    summary = {
        "revision": REVISION,
        "model": MODEL,
        "files": len(entries),
        "bytes": sum(item["size"] for item in entries),
        "tensors": len(keys),
        "shards": shards,
    }
    (ROOT / "base-ready.json").write_text(json.dumps(summary) + "\n")


if __name__ == "__main__":
    cache()
