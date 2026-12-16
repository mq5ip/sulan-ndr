"""Idempotent bootstrap: initial administrator account.

Security model (T32 / F-01): there is NO fixed default administrator password.
- If NDR_INITIAL_ADMIN_PASSWORD is provided it is used once to create the admin.
- Otherwise a random strong password is generated and written to
  <data_dir>/initial_admin_password.txt (mode 0600; best effort on Windows).
  The password value is never written to logs; only the file path is logged.
- The initial admin must change the password on first login; the bootstrap
  password file is removed once the admin has changed the password.
"""
from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.auth import User

from .config import settings
from .security import hash_password

logger = logging.getLogger("ndr.bootstrap")

DEFAULT_ADMIN_USERNAME = "admin"
# Kept only for import compatibility; never used as a credential.
DEFAULT_ADMIN_PASSWORD = None


def initial_password_file() -> Path:
    return settings.initial_admin_password_file


def remove_initial_password_file() -> None:
    """Delete the bootstrap password file (called after the first password change)."""
    path = initial_password_file()
    try:
        if path.is_file():
            path.unlink()
            logger.info("initial administrator password file removed after password change")
    except OSError:  # pragma: no cover
        logger.warning("could not remove initial admin password file %s", path)


def _write_initial_password_file(password: str) -> Path | None:
    path = initial_password_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(password + chr(10), encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:  # pragma: no cover - Windows / non POSIX
            pass
        return path
    except OSError:  # pragma: no cover
        logger.error("cannot write initial administrator password file under %s", path.parent)
        return None


def _resolve_initial_password() -> tuple[str, Path | None]:
    provided = (settings.initial_admin_password or "").strip()
    if provided:
        return provided, None
    # Random 18 bytes urlsafe + mixed classes => satisfies complexity policy.
    password = secrets.token_urlsafe(18) + "aA1!"
    path = _write_initial_password_file(password)
    return password, path


def ensure_default_admin(db: Session) -> User | None:
    """Create the initial admin only when the users table is empty."""
    count = db.scalar(select(func.count()).select_from(User)) or 0
    if count > 0:
        return None
    password, path = _resolve_initial_password()
    user = User(
        username=DEFAULT_ADMIN_USERNAME,
        password_hash=hash_password(password),
        role="admin",
        is_active=True,
        must_change_password=True,
    )
    db.add(user)
    db.flush()
    if path is not None:
        logger.warning(
            "首次启动：已创建初始管理员账号 username=%s；随机初始密码已写入 0600 文件 %s（请在本机读取），首次登录必须修改密码",
            DEFAULT_ADMIN_USERNAME, path,
        )
        try:
            print(
                f"[溯澜 NDR] 初始管理员账号: {DEFAULT_ADMIN_USERNAME}；随机初始密码文件: {path}（仅本机可读，首次登录必须修改密码）",
                flush=True,
            )
        except Exception:  # pragma: no cover
            pass
    else:
        logger.warning(
            "首次启动：已创建初始管理员账号 username=%s（初始密码来自 NDR_INITIAL_ADMIN_PASSWORD），首次登录必须修改密码",
            DEFAULT_ADMIN_USERNAME,
        )
    return user
