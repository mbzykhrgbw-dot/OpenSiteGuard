"""Compare GitHub source archives with a local tag, without extracting files."""
import argparse
import hashlib
from functools import partial
from pathlib import Path
import subprocess
import tarfile
import zipfile


def check_archive(path, entries, expected):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    prefix = None
    remaining = expected.copy()
    for name, size, read in entries:
        root, sep, relative = name.partition("/")
        if prefix is None:
            prefix = root
        if not sep or not root or root != prefix or relative not in remaining:
            raise ValueError(f"{path}: unexpected or duplicate member {name!r}")
        content = remaining.pop(relative)
        if size != len(content) or read() != content:
            raise ValueError(f"{path}: changed content for {relative!r}")
    if remaining:
        raise ValueError(f"{path}: missing files {sorted(remaining)}")
    print(f"{path}: {len(expected)} matching files, SHA256 {digest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("zip", type=Path)
    parser.add_argument("tar", type=Path)
    args = parser.parse_args()
    ref = "refs/tags/" + args.tag
    commit = subprocess.check_output(["git", "rev-parse", "--verify", ref + "^{commit}"],
                                     text=True).strip()
    print(f"Reference: {args.tag} {commit}")
    names = subprocess.check_output(["git", "ls-tree", "-rz", "--name-only", commit])
    expected = {name.decode(): subprocess.check_output(["git", "show", commit + ":" + name.decode()])
                for name in names.split(b"\0") if name}
    with zipfile.ZipFile(args.zip) as z:
        if z.comment != commit.encode():
            raise ValueError("ZIP commit does not match the tag")
        entries = ((f.filename, f.file_size, partial(z.read, f))
                   for f in z.infolist() if not f.is_dir())
        check_archive(args.zip, entries, expected)
    with tarfile.open(args.tar, "r:gz") as t:
        if t.pax_headers.get("comment") != commit:
            raise ValueError("TAR commit does not match the tag")
        if any(not (f.isdir() or f.isfile()) for f in t):
            raise ValueError("Unexpected link or special file in TAR")
        def read_member(member):
            with t.extractfile(member) as stream:
                return stream.read()

        entries = ((f.name, f.size, partial(read_member, f))
                   for f in t if f.isfile())
        check_archive(args.tar, entries, expected)


if __name__ == "__main__":
    main()
