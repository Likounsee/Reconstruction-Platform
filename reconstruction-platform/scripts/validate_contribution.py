#!/usr/bin/env python3
"""Validate PR metadata without executing contributor code."""
import json, pathlib, sys, urllib.parse
MAX_PATCH_BYTES=5*1024*1024
ALLOWED_SUFFIXES={".toml",".playbook",".bin"}
ALLOWED_HOSTS={"github.com","raw.githubusercontent.com","release-assets.githubusercontent.com"}
def fail(message): raise SystemExit("contribution rejected: "+message)
def main():
    if len(sys.argv)!=2: fail("usage: validate_contribution.py PR_FILES_JSON")
    files=json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")); total=0
    for item in files:
        name=item.get("filename","")
        if item.get("status")=="removed": continue
        path=pathlib.PurePosixPath(name)
        if not name.startswith("games/"): fail("path outside games/: "+name)
        if path.suffix.lower() not in ALLOWED_SUFFIXES: fail("unsupported file type: "+name)
        if ".." in path.parts: fail("path traversal: "+name)
        url=item.get("raw_url") or ""
        if url and urllib.parse.urlparse(url).hostname not in ALLOWED_HOSTS: fail("unapproved raw URL host")
        total+=len((item.get("patch") or "").encode("utf-8"))
    if total>=MAX_PATCH_BYTES: fail(f"patch payload must be < 5 MiB, got {total}")
    print(f"validated {len(files)} changed files; patch bytes={total}")
if __name__=="__main__": main()
