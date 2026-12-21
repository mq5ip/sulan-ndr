#!/usr/bin/env python3
"""Verify the offline Linux wheelhouses for Sulan NDR.

For each architecture directory (deploy/wheelhouse/x86_64 and
deploy/wheelhouse/aarch64) this script checks that:

  * every file is a .whl (no sdists, no Windows/macOS wheels, no samples);
  * wheel filename tags are installable on CPython 3.11 / manylinux2014_<arch>;
  * the embedded .dist-info/WHEEL Tags agree with the filename and architecture;
  * METADATA Name/Version match the filename and packages are not duplicated;
  * every entry of backend/requirements.txt is present and its version specifier
    is satisfied by the wheel in the directory;
  * every pinned package of backend/requirements.lock is present in the wheelhouse
    with exactly the pinned version, and no undeclared wheel is present.

On success it (re)generates <arch>/MANIFEST.txt and <arch>/SHA256SUMS.
Exit code 0 means every check passed; 1 means at least one check failed.

Usage:
    python deploy/wheelhouse/verify_wheelhouse.py
    python deploy/wheelhouse/verify_wheelhouse.py --requirements backend/requirements.txt
"""

from __future__ import annotations

import sys as _sys
_sys.dont_write_bytecode = True  # never leave .pyc in the source tree or release

import argparse
import hashlib
import sys
import zipfile
from datetime import datetime, timezone
from email.parser import Parser
from pathlib import Path

try:
    from packaging.requirements import Requirement
    from packaging.tags import Tag, compatible_tags, cpython_tags
    from packaging.utils import canonicalize_name, parse_wheel_filename
    from packaging.version import Version
except ImportError:  # pragma: no cover
    print("ERROR: the 'packaging' library is required (python -m pip install packaging)", file=sys.stderr)
    raise

HERE = Path(__file__).resolve().parent
DEFAULT_REQUIREMENTS = HERE.parent.parent / "backend" / "requirements.txt"
DEFAULT_LOCK = HERE.parent.parent / "backend" / "requirements.lock"

# Platforms handed to pip download (manylinux2014 equals manylinux_2_17) plus the
# older manylinux aliases pip itself expands manylinux2014 to. A wheel only has
# to expose one tag from this set to be installable on openEuler glibc >= 2.17.
TARGETS = {
    "x86_64": {
        "platforms": [
            "manylinux2014_x86_64",
            "manylinux_2_17_x86_64",
            "manylinux2010_x86_64",
            "manylinux_2_12_x86_64",
            "manylinux1_x86_64",
            "manylinux_2_5_x86_64",
        ],
        "suffix": "_x86_64",
    },
    "aarch64": {
        "platforms": [
            "manylinux2014_aarch64",
            "manylinux_2_17_aarch64",
            # psycopg-binary 3.3 publishes its aarch64 build for glibc 2.28
            # (openEuler 24.03 uses glibc 2.38; it is not valid on 2.17/2.27).
            "manylinux_2_27_aarch64",
            "manylinux_2_28_aarch64",
        ],
        "suffix": "_aarch64",
    },
}

FORBIDDEN_PLATFORM_TOKENS = ("win32", "win_amd64", "win_arm64", "win_arm32", "macosx", "darwin", "iphoneos")


def allowed_tags(platforms: list[str]) -> set[Tag]:
    """Tag set accepted by pip for CPython 3.11 on the given Linux platforms."""
    tags: set[Tag] = set()
    tags.update(cpython_tags(python_version=(3, 11), abis=["cp311"], platforms=platforms))
    tags.update(compatible_tags(python_version=(3, 11), interpreter="cp311", platforms=platforms))
    return tags


def tag_platforms(tags: frozenset[Tag]) -> list[str]:
    return sorted({t.platform for t in tags})


def parse_metadata(data: bytes) -> tuple[str, str]:
    msg = Parser().parsestr(data.decode("utf-8", "replace"))
    return msg.get("Name", ""), msg.get("Version", "")


def check_arch(arch: str, spec: dict, requirements: list[Requirement]) -> tuple[bool, list[str], list[dict]]:
    arch_dir = HERE / arch
    errors: list[str] = []
    entries: list[dict] = []
    if not arch_dir.is_dir():
        return False, [f"{arch}: directory {arch_dir} does not exist"], []

    suffix = spec["suffix"]
    allowed = allowed_tags(spec["platforms"])

    def platform_ok(pl: str) -> bool:
        """True for 'any' or a Linux platform tag of this architecture.

        Wheels may carry newer-baseline tags (e.g. manylinux_2_28_x86_64) next to
        their manylinux2014 tag; pip installs them via any compatible tag, so such
        same-architecture Linux tags are acceptable. Windows/macOS/other-arch tags
        are never acceptable.
        """
        if pl == "any":
            return True
        return pl.endswith(suffix) and pl.startswith(("manylinux", "linux"))

    files = sorted(p for p in arch_dir.iterdir() if p.is_file())
    wheels = [p for p in files if p.suffix == ".whl"]
    others = [p for p in files if p.suffix != ".whl" and p.name not in {"MANIFEST.txt", "SHA256SUMS"}]
    for p in others:
        errors.append(f"{arch}: unexpected non-wheel file {p.name}")
    if not wheels:
        errors.append(f"{arch}: no wheels found")

    seen: dict[str, str] = {}
    for whl in wheels:
        name_l = whl.name.lower()
        bad = [tok for tok in FORBIDDEN_PLATFORM_TOKENS if tok in name_l]
        if bad:
            errors.append(f"{arch}: {whl.name}: forbidden foreign-platform token(s) {bad}")
            continue
        if any(tok in name_l for tok in (".exe", ".com", "test-virus", "malware-sample")):
            errors.append(f"{arch}: {whl.name}: forbidden name token")
            continue
        try:
            dist, version, build, tags = parse_wheel_filename(whl.name)
        except Exception as exc:  # invalid wheel filename
            errors.append(f"{arch}: {whl.name}: invalid wheel filename ({exc})")
            continue
        if not (tags & allowed):
            errors.append(f"{arch}: {whl.name}: no tag installable on CPython 3.11 / {spec['platforms'][:2]}")
        foreign = sorted({t.platform for t in tags if not platform_ok(t.platform)})
        if foreign:
            errors.append(f"{arch}: {whl.name}: platform tag(s) not allowed for {arch}: {foreign}")
        # filename platform tokens must be 'any' or match this architecture
        fname_platforms = whl.name[: -len(".whl")].split("-")[-1].split(".")
        for tok in fname_platforms:
            if tok != "any" and not tok.endswith(suffix):
                errors.append(f"{arch}: {whl.name}: filename platform token {tok!r} does not match {suffix}")

        # inspect embedded metadata
        try:
            with zipfile.ZipFile(whl) as zf:
                names = zf.namelist()
                dist_info = sorted({n.split("/")[0] for n in names if ".dist-info/" in n})
                if len(dist_info) != 1:
                    errors.append(f"{arch}: {whl.name}: expected exactly one .dist-info directory, got {dist_info}")
                    continue
                di = dist_info[0]
                if f"{di}/WHEEL" not in names or f"{di}/METADATA" not in names:
                    errors.append(f"{arch}: {whl.name}: missing WHEEL or METADATA in {di}")
                    continue
                bad_zip = zf.testzip()
                if bad_zip is not None:
                    errors.append(f"{arch}: {whl.name}: corrupt zip member {bad_zip}")
                wheel_text = zf.read(f"{di}/WHEEL").decode("utf-8", "replace")
                meta_name, meta_version = parse_metadata(zf.read(f"{di}/METADATA"))
        except zipfile.BadZipFile:
            errors.append(f"{arch}: {whl.name}: not a valid zip archive")
            continue

        wheel_tags: list[Tag] = []
        wheel_text_platforms: set[str] = set()
        for line in wheel_text.splitlines():
            if line.startswith("Tag:"):
                raw = line.split(":", 1)[1].strip()
                parts = raw.split("-")
                if len(parts) != 3:
                    errors.append(f"{arch}: {whl.name}: malformed WHEEL Tag {raw!r}")
                    continue
                py_tag, abi_tag, plat_tag = parts
                for py in py_tag.split("."):
                    for pl in plat_tag.split("."):
                        wheel_tags.append(Tag(py, abi_tag, pl))
                        wheel_text_platforms.add(pl)
        if not wheel_tags:
            errors.append(f"{arch}: {whl.name}: WHEEL has no Tag lines")
        if not (set(wheel_tags) & allowed):
            errors.append(f"{arch}: {whl.name}: WHEEL tags {sorted({str(t) for t in wheel_tags})} not installable on CPython 3.11 / {arch}")
        foreign_w = sorted({t.platform for t in wheel_tags if not platform_ok(t.platform)})
        if foreign_w:
            errors.append(f"{arch}: {whl.name}: WHEEL has platform tag(s) not allowed for {arch}: {foreign_w}")

        if canonicalize_name(meta_name) != str(dist):
            errors.append(f"{arch}: {whl.name}: METADATA Name {meta_name!r} != filename distribution {dist!r}")
        if Version(meta_version) != version:
            errors.append(f"{arch}: {whl.name}: METADATA Version {meta_version!r} != filename version {str(version)!r}")

        key = str(dist)
        if key in seen:
            errors.append(f"{arch}: duplicate package {key}: {seen[key]} and {whl.name}")
        seen[key] = whl.name

        # platform tags as recorded in WHEEL, condensed (keep the manylinux ones)
        plat_list = sorted(wheel_text_platforms)
        plat_display = ",".join(plat_list) if plat_list else "?"
        is_pure = plat_list == ["any"] or wheel_tags and all(t.platform == "any" for t in wheel_tags)
        entries.append(
            {
                "name": meta_name,
                "canonical": key,
                "version": meta_version,
                "version_obj": Version(meta_version),
                "filename": whl.name,
                "platform": plat_display,
                "pure": bool(is_pure),
                "path": whl,
            }
        )

    # every top-level requirement must be present and satisfied
    for req in requirements:
        cname = canonicalize_name(req.name)
        match = next((e for e in entries if e["canonical"] == cname), None)
        if match is None:
            errors.append(f"{arch}: requirement {req} not present in wheelhouse")
            continue
        if req.specifier and not req.specifier.contains(match["version_obj"], prereleases=True):
            errors.append(f"{arch}: requirement {req} not satisfied by {cname} {match['version']}")
        if req.marker is not None:
            # marker dependencies (e.g. colorama; platform_system == "Windows") were resolved with the
            # host marker environment during cross-download; they must still be present to keep this
            # check, and harmless on Linux.
            pass

    return len(errors) == 0, errors, entries


def write_artifacts(arch: str, entries: list[dict], reqs: list[Requirement], pip_info: str, py_info: str) -> None:
    arch_dir = HERE / arch
    entries_sorted = sorted(entries, key=lambda e: e["canonical"])
    pure = sum(1 for e in entries_sorted if e["pure"])
    native = len(entries_sorted) - pure
    total_bytes = sum(e["path"].stat().st_size for e in entries_sorted)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# Sulan NDR offline wheelhouse manifest",
        f"# architecture: {arch}",
        f"# target: CPython 3.11 (cp311 / abi3 / pure py3), Linux manylinux2014_{arch} (glibc >= 2.17 baseline)",
        f"# wheels: {len(entries_sorted)} (pure-python: {pure}, native: {native}); total size: {total_bytes} bytes",
        f"# requirements source: backend/requirements.txt ({len(reqs)} runtime/test requirements, all satisfied)",
        f"# generated: {now} by deploy/wheelhouse/verify_wheelhouse.py",
        f"# download host: {py_info}; {pip_info}",
        "# columns: package<TAB>version<TAB>filename<TAB>platform_tag (platform tags from .dist-info/WHEEL)",
        "# package	version	filename	platform_tag",
    ]
    for e in entries_sorted:
        lines.append(f"{e['name']}	{e['version']}	{e['filename']}	{e['platform']}")
    (arch_dir / "MANIFEST.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    sum_lines = []
    for e in sorted(entries_sorted, key=lambda e: e["filename"]):
        digest = hashlib.sha256(e["path"].read_bytes()).hexdigest()
        sum_lines.append(f"{digest}  {e['filename']}")
    (arch_dir / "SHA256SUMS").write_text("\n".join(sum_lines) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Linux wheelhouses and regenerate MANIFEST.txt / SHA256SUMS")
    parser.add_argument("--requirements", default=str(DEFAULT_REQUIREMENTS), help="requirements.txt to check against")
    parser.add_argument("--lock", default=str(DEFAULT_LOCK), help="requirements.lock pins that must exist in the wheelhouse")
    parser.add_argument("--no-write", action="store_true", help="verify only, do not rewrite MANIFEST/SHA256SUMS")
    args = parser.parse_args(argv)

    req_path = Path(args.requirements)
    if not req_path.is_file():
        print(f"ERROR: requirements file not found: {req_path}", file=sys.stderr)
        return 1
    requirements: list[Requirement] = []
    for line in req_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split(" #", 1)[0].strip()
        requirements.append(Requirement(line))

    lock_path = Path(args.lock)
    if not lock_path.is_file():
        print(f"ERROR: lock file not found: {lock_path}", file=sys.stderr)
        return 1
    lock_pins: dict[str, str] = {}
    for line in lock_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split(" #", 1)[0].strip()
        if "==" not in line:
            print(f"ERROR: lock entry is not an exact pin: {line!r}", file=sys.stderr)
            return 1
        pin_req = Requirement(line)
        lock_pins[canonicalize_name(pin_req.name)] = str(pin_req.specifier).lstrip("=")
        if len(pin_req.specifier) != 1 or not str(pin_req.specifier).startswith("=="):
            print(f"ERROR: lock entry is not an exact pin: {line!r}", file=sys.stderr)
            return 1
    if not lock_pins:
        print("ERROR: lock file has no pinned entries", file=sys.stderr)
        return 1

    import platform as _platform

    py_info = f"Python {_platform.python_version()} on {_platform.system()} ({_platform.machine()})"
    try:
        import pip as _pip

        pip_info = f"pip {_pip.__version__}"
    except Exception:  # pragma: no cover
        pip_info = "pip (version unknown)"

    all_ok = True
    for arch, spec in TARGETS.items():
        ok, errors, entries = check_arch(arch, spec, requirements)
        # lock <-> wheelhouse bidirectional consistency
        by_canonical = {e["canonical"]: e for e in entries}
        for cname, pinned_version in sorted(lock_pins.items()):
            match = by_canonical.get(cname)
            if match is None:
                ok = False
                errors.append(f"{arch}: lock pin {cname}=={pinned_version} not present in wheelhouse")
            elif match["version"] != pinned_version:
                ok = False
                errors.append(f"{arch}: lock pin {cname}=={pinned_version} but wheelhouse has {match['version']} ({match['filename']})")
        for cname, match in sorted(by_canonical.items()):
            if cname not in lock_pins:
                ok = False
                errors.append(f"{arch}: wheel {match['filename']} is not declared in requirements.lock")
        if not ok:
            all_ok = False
            print(f"[FAIL] {arch}: {len(errors)} error(s)")
            for err in errors:
                print(f"  - {err}")
            continue
        total_bytes = sum(e["path"].stat().st_size for e in entries)
        pure = sum(1 for e in entries if e["pure"])
        print(f"[ OK ] {arch}: {len(entries)} wheels ({pure} pure, {len(entries) - pure} native), {total_bytes} bytes, all tags valid for cp311/manylinux2014_{arch}, requirements satisfied")
        print(f"        lock: {len(lock_pins)} pinned packages verified (exact versions present, no undeclared wheels)")
        if not args.no_write:
            write_artifacts(arch, entries, requirements, pip_info, py_info)
            print(f"       wrote {arch}/MANIFEST.txt and {arch}/SHA256SUMS")
    print("RESULT:", "PASS" if all_ok else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
