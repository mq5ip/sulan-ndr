#!/usr/bin/env python3
"""溯澜 NDR 发布 ZIP 归档辅助工具（仅标准库，Python 3.11+）。

用法:
  release_zip.py pack <stage_root> <pkg_dir> <out.zip>     将 stage_root/pkg_dir 打包为 out.zip
  release_zip.py extract <archive.zip> <dest_dir>           安全解压（拒绝绝对路径/..，保留权限位）
  release_zip.py list <archive.zip>                         列出成员（每行一个）
  release_zip.py has-pyc <archive.zip>                      包含 __pycache__/*.pyc/*.pyo 时退出 1
"""
from __future__ import annotations

import os
import stat
import sys
import zipfile


def _iter_files(stage_root: str, pkg_dir: str):
    base = os.path.join(stage_root, pkg_dir)
    if not os.path.isdir(base):
        raise SystemExit(f'package directory not found: {base}')
    # include directories for stable empty-dir preservation, sorted
    entries: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        filenames.sort()
        rel_dir = os.path.relpath(dirpath, base)
        if rel_dir != '.':
            entries.append((dirpath, pkg_dir + '/' + rel_dir.replace(os.sep, '/')))
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, base).replace(os.sep, '/')
            entries.append((full, pkg_dir + '/' + rel))
    return entries


def pack(stage_root: str, pkg_dir: str, out_zip: str) -> int:
    out_abs = os.path.abspath(out_zip)
    os.makedirs(os.path.dirname(out_abs) or '.', exist_ok=True)
    tmp = out_abs + '.tmp'
    count = 0
    with zipfile.ZipFile(tmp, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for full, arcname in _iter_files(stage_root, pkg_dir):
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            st = os.stat(full)
            zi = zipfile.ZipInfo.from_file(full, arcname)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = ((stat.S_IMODE(st.st_mode) | stat.S_IFREG) << 16)
            with open(full, 'rb') as fh:
                zf.writestr(zi, fh.read())
            count += 1
    os.replace(tmp, out_abs)
    print(f'packed {count} files -> {out_abs}')
    return 0


def _check_members(zf: zipfile.ZipFile) -> None:
    for zi in zf.infolist():
        name = zi.filename.replace('\\', '/')
        if not name or name.startswith('/') or (len(name) >= 2 and name[1] == ':'):
            raise SystemExit(f'unsafe archive path: {zi.filename}')
        if any(part == '..' for part in name.split('/')):
            raise SystemExit(f'unsafe archive path: {zi.filename}')


def extract(archive: str, dest: str) -> int:
    dest_abs = os.path.abspath(dest)
    os.makedirs(dest_abs, exist_ok=True)
    root = os.path.realpath(dest_abs)
    with zipfile.ZipFile(archive) as zf:
        _check_members(zf)
        for zi in zf.infolist():
            name = zi.filename.replace('\\', '/')
            target = os.path.realpath(os.path.join(dest_abs, name))
            if not (target == root or target.startswith(root + os.sep)):
                raise SystemExit(f'unsafe archive path: {zi.filename}')
        for zi in zf.infolist():
            name = zi.filename.replace('\\', '/')
            target = os.path.join(dest_abs, name)
            if zi.is_dir() or name.endswith('/'):
                os.makedirs(target, exist_ok=True)
                mode = (zi.external_attr >> 16) & 0o777
                if mode:
                    try:
                        os.chmod(target, mode | 0o700)
                    except OSError:
                        pass
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(zi) as src, open(target, 'wb') as out:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
            mode = (zi.external_attr >> 16) & 0o777
            if mode:
                try:
                    os.chmod(target, mode)
                except OSError:
                    pass
    print(f'extracted {archive} -> {dest_abs}')
    return 0


def list_members(archive: str) -> int:
    with zipfile.ZipFile(archive) as zf:
        for name in zf.namelist():
            print(name)
    return 0


def has_pyc(archive: str) -> int:
    bad = []
    with zipfile.ZipFile(archive) as zf:
        for name in zf.namelist():
            parts = name.split('/')
            if '__pycache__' in parts or name.endswith(('.pyc', '.pyo')):
                bad.append(name)
    for name in bad[:20]:
        print(name)
    return 1 if bad else 0


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == 'pack' and len(argv) == 5:
        return pack(argv[2], argv[3], argv[4])
    if cmd == 'extract' and len(argv) == 4:
        return extract(argv[2], argv[3])
    if cmd == 'list' and len(argv) == 3:
        return list_members(argv[2])
    if cmd == 'has-pyc' and len(argv) == 3:
        return has_pyc(argv[2])
    print(__doc__)
    return 2


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
