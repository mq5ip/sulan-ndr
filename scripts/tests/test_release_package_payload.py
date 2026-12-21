# -*- coding: utf-8 -*-
"""t39 发布包载荷契约回归：不联网、不签名、不改真实 release/构建版本。

真实构建由发布任务单独执行；这些测试锁定 build-release.sh 与 install.sh 的清单一致性、
必需/可选文档边界，以及 staging 自检接线与内嵌 ZIP 校验对缺失/空文件的拒绝逻辑。
"""
from __future__ import annotations

import re
import subprocess
import sys
import zipfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = SCRIPTS_DIR.parent
REPO_ROOT = SRC_DIR.parent
BUILD_SCRIPT = SCRIPTS_DIR / "build-release.sh"
INSTALL_SCRIPT = SRC_DIR / "install.sh"

NEW_POSTGRES_HELPERS = {
    "restore_postgres.py",
    "postgres_setup.py",
    "migrate_sqlite_to_pg.py",
    "postgres_install.py",
}
NEW_RUNTIME_DOCS = {
    "POSTGRESQL_DEPLOYMENT.md",
    "PERFORMANCE.md",
    "STORAGE_ARCHITECTURE.md",
    "HTTPS_CERTIFICATE.md",
    "TLS_DECRYPTION.md",
    "TTS.md",
    "SANDBOX_REMOTE_RESEARCH.md",
}
INTERNAL_ONLY_DOCS = {"GLOBAL_CHECK_REPORT.md", "RELEASE_SIGNING.md"}


def _build_text() -> str:
    return BUILD_SCRIPT.read_text(encoding="utf-8")


def _shell_array(name: str) -> list[str]:
    """读取 build-release.sh 顶层的一行一项 ASCII 数组（不接受重复项）。"""
    text = _build_text()
    match = re.search(rf"(?ms)^{re.escape(name)}=\(\n(.*?)\n\)", text)
    assert match, f"build-release.sh 缺少数组 {name}"
    values = []
    for raw in match.group(1).splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        values.extend(line.split())
    assert values and len(values) == len(set(values)), f"{name} 为空或重复: {values}"
    return values


def _installer_deploy_files() -> set[str]:
    text = INSTALL_SCRIPT.read_text(encoding="utf-8")
    loop = re.search(
        r'for f in ([^;\n]+); do\s*\n\s*if \[ -f "\$src/deploy/\$f" \]; then cp "'
        r'\$src/deploy/\$f" "\$rel/deploy/\$f"; fi',
        text,
    )
    assert loop, "找不到 install.sh copy_release_payload 的 deploy 循环"
    required = set(loop.group(1).split())
    # 离线升级助手由独立分支复制；旧包缺它仍可安装，但新构建的正式包必须包含它。
    required.update(re.findall(r'cp "\$src/deploy/([A-Za-z0-9_.-]+)" "\$rel/deploy/\1"', text))
    return required


def test_required_deploy_files_cover_installer_payload_contract():
    required = set(_shell_array("REQUIRED_DEPLOY_FILES"))
    installer = _installer_deploy_files()
    assert NEW_POSTGRES_HELPERS <= required
    assert {
        "migrate.py", "backup.py", "offline_upgrade_helper.py",
        "docker-entrypoint.sh", "healthcheck.py", "Dockerfile",
        "Dockerfile.dockerignore", "docker-compose.yml", "docker-compose.host.yml",
    } <= required
    assert "offline_upgrade_helper.py" in installer
    assert installer <= required, f"built payload misses installer files: {installer - required}"
    assert required == installer, f"update builder/installer contract together: {required ^ installer}"
    for name in sorted(required):
        path = SRC_DIR / "deploy" / name
        assert path.is_file() and path.stat().st_size > 0, f"必需 deploy 文件不存在/为空: {path}"


def test_docs_are_classified_and_manuals_are_copied_by_wildcard():
    required = set(_shell_array("REQUIRED_DOC_FILES"))
    optional = set(_shell_array("OPTIONAL_DOC_FILES"))
    text = _build_text()
    assert NEW_RUNTIME_DOCS <= required
    assert required.isdisjoint(optional)
    actual = {p.name for p in (SRC_DIR / "docs").glob("*.md")}
    assert actual == required | optional | INTERNAL_ONLY_DOCS, (
        f"新增文档须显式归类: {actual - required - optional - INTERNAL_ONLY_DOCS}; "
        f"清单中不存在的文档: {(required | optional) - actual}"
    )
    for name in sorted(required):
        path = SRC_DIR / "docs" / name
        assert path.is_file() and path.stat().st_size > 0, f"必需文档不存在/为空: {path}"
    # 旧版历史/审计文档保持原样：存在才复制；必需运行时/运维文档则直接 cp，不得静默跳过。
    assert 'for f in "${OPTIONAL_DOC_FILES[@]}"; do' in text
    assert 'if [ -f "$ROOT/docs/$f" ]; then cp "$ROOT/docs/$f" "$dst/docs/$f"; fi' in text
    assert 'for f in "${REQUIRED_DOC_FILES[@]}"; do' in text
    copy_fn = text.split("copy_common() {", 1)[1].split("\nverify_payload_tree() {", 1)[0]
    req_loop = copy_fn.split('for f in "${REQUIRED_DOC_FILES[@]}"; do', 1)[1].split("done", 1)[0]
    assert 'cp "$ROOT/docs/$f" "$dst/docs/$f"' in req_loop
    assert "if [ -f" not in req_loop
    # manuals/*.md 自动通配复制（全部顶层 Markdown，不含截图资产），自检以同样通配生成必需清单。
    manuals = sorted((REPO_ROOT / "manuals").glob("*.md"))
    assert manuals, "仓库缺少 manuals/*.md"
    assert 'for f in "$REPO_ROOT"/manuals/*.md; do' in copy_fn
    assert 'cp "$f" "$dst/manuals/"' in copy_fn
    assert 'REQUIRED_PAYLOAD_PATHS+=("manuals/$(basename "$_manual_file")")' in text
    modules = sorted((SRC_DIR / "docs" / "modules").glob("*.md"))
    assert modules and 'cp -R "$ROOT/docs/modules" "$dst/docs/modules"' in copy_fn


def test_build_gates_check_staging_and_real_archive_and_chmod_scripts():
    text = _build_text()
    for call in (
        'verify_payload_tree "$dst" "staging-$arch"',
        'verify_payload_tree "$dst" "staging-offline-all"',
        'verify_payload_archive "$pkg" "archive-$arch"',
        'verify_payload_archive "$pkg" "archive-offline-all"',
    ):
        assert call in text, f"缺少载荷自检调用: {call}"
    assert text.count('if ! verify_payload_tree "$dst" "staging-') == 2
    assert text.count('if ! verify_payload_archive "$pkg" "archive-') == 2
    copy_fn = text.split("copy_common() {", 1)[1].split("\nverify_payload_tree() {", 1)[0]
    assert 'for f in "${REQUIRED_DEPLOY_FILES[@]}"; do\n    cp "$ROOT/deploy/$f" "$dst/deploy/$f"' in copy_fn
    chmod_lines = [line for line in text.splitlines() if 'chmod 755 "$dst/install.sh"' in line]
    assert len(chmod_lines) == 1
    for name in _shell_array("REQUIRED_DEPLOY_FILES"):
        if name.endswith((".py", ".sh")):
            assert f'"$dst/deploy/{name}"' in chmod_lines[0], f"chmod 755 缺少 {name}"
    tree_fn = text.split("verify_payload_tree() {", 1)[1].split("verify_payload_archive() {", 1)[0]
    assert 'if [ ! -s "$dst/$rel" ]; then missing+=("$rel"); fi' in tree_fn
    assert "return 1" in tree_fn and "return 0" in tree_fn


def _embedded_archive_validator() -> str:
    text = _build_text()
    marker = "verify_payload_archive() {"
    body = text.split(marker, 1)[1]
    start = body.index("<<'PY'\n") + len("<<'PY'\n")
    end = body.index("\nPY\n", start)
    return body[start:end]


def test_embedded_archive_validator_accepts_complete_and_rejects_missing_or_empty(tmp_path):
    code = _embedded_archive_validator()
    rels = ["deploy/restore_postgres.py", "docs/POSTGRESQL_DEPLOYMENT.md", "manuals/安装部署手册.md"]
    archive = tmp_path / "package.zip"
    root = "sulan-ndr-test"

    def run(*relative_paths: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", "-c", code, str(archive), root, *relative_paths],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
        )

    with zipfile.ZipFile(archive, "w") as zf:
        for rel in rels:
            zf.writestr(f"{root}/{rel}", b"content\n")
    ok = run(*rels)
    assert ok.returncode == 0, ok.stderr
    assert "3 项" in ok.stdout
    missing = run(*rels, "deploy/not-present.py")
    assert missing.returncode != 0 and "deploy/not-present.py" in missing.stderr
    with zipfile.ZipFile(archive, "a") as zf:
        zf.writestr(f"{root}/deploy/empty.py", b"")
    empty = run(*rels, "deploy/empty.py")
    assert empty.returncode != 0 and "deploy/empty.py" in empty.stderr


def test_optional_files_keep_presence_checks_while_required_copies_are_direct():
    text = _build_text()
    copy_fn = text.split("copy_common() {", 1)[1].split("\nverify_payload_tree() {", 1)[0]
    # 可选 README/部署测试/探针/兼容 wheelhouse 保持条件复制；必需 deploy 已直接复制。
    assert '[ -f "$ROOT/deploy/README.md" ] && cp ' in copy_fn
    assert 'if [ -d "$ROOT/deploy/probe" ]; then' in copy_fn
    assert 'if [ -d "$ROOT/deploy/tests" ]; then' in copy_fn
    assert 'if [ -d "$ROOT/deploy/certs" ]; then' in copy_fn
    assert 'for f in README.md verify_wheelhouse.py; do' in copy_fn
    assert 'if [ -f "$ROOT/deploy/wheelhouse/$f" ]; then cp "$ROOT/deploy/wheelhouse/$f" "$dst/deploy/wheelhouse/$f"; fi' in copy_fn
    # 必需 deploy 的直接 cp 循环由 test_build_gates_check_staging_and_real_archive_and_chmod_scripts 断言。
