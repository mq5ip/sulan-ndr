"""ReDoS guard for user-supplied regular expressions (T30 F-10 / T31 Q-06).

Python's ``re`` engine has no timeout. Rules that contain nested quantifiers
(``(a+)+``), quantified alternations with overlapping branches (``(a|aa)+``) or
backreferences can take exponential time on crafted input. This guard rejects
those shapes at validation time while still allowing ordinary patterns.
"""
from __future__ import annotations

import re

MAX_REGEX_LENGTH = 8192
_QUANT_CHARS = "*+?"
_MAX_BRANCH_LEN = 256
_GROUP_MARK = "\x02"
_CLASS_MARK = "\x03"


def _new_frame() -> dict:
    return {"quant": False, "alt": False, "cur": "", "alts": []}


def _append(frame: dict, token: str) -> None:
    if len(frame["cur"]) < _MAX_BRANCH_LEN:
        frame["cur"] += token


def _alternatives_overlap(alts: list[str]) -> bool:
    """True when two alternation branches can match the same prefix (ambiguous)."""
    if len(alts) < 2:
        return False
    for i in range(len(alts)):
        a = alts[i]
        for j in range(i + 1, len(alts)):
            b = alts[j]
            if not a or not b:
                return True
            if a.startswith(b) or b.startswith(a):
                return True
    return False


def regex_safety_error(pattern: str) -> str | None:
    """Return a human-readable reason when *pattern* is unsafe, else None."""
    if not isinstance(pattern, str):
        return "正则表达式必须为字符串"
    if len(pattern) > MAX_REGEX_LENGTH:
        return f"正则表达式过长（最长 {MAX_REGEX_LENGTH} 字符）"
    i = 0
    n = len(pattern)
    stack: list[dict] = []
    in_class = False
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            nxt = pattern[i + 1] if i + 1 < n else ""
            if in_class:
                i += 2
                continue
            if nxt.isdigit() and nxt != "0":
                return "不允许反向引用（可能导致 ReDoS）"
            if nxt == "g":
                return "不允许反向引用（可能导致 ReDoS）"
            if stack:
                _append(stack[-1], "\\" + nxt)
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
                if stack:
                    _append(stack[-1], _CLASS_MARK)
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            stack.append(_new_frame())
            # skip group prefix: (?:, (?=, (?!, (?<=, (?<!, (?P<name>, (?#...)
            if i + 1 < n and pattern[i + 1] == "?":
                j = i + 2
                if j < n and pattern[j] == "P" and j + 1 < n and pattern[j + 1] == "=":
                    return "不允许命名反向引用（可能导致 ReDoS）"
                if j < n and pattern[j] == "P" and j + 1 < n and pattern[j + 1] == "<":
                    end = pattern.find(">", j + 2)
                    if end != -1:
                        i = end + 1
                        continue
                elif j < n and pattern[j] == "<":
                    # lookbehind (?<= / (?<!
                    i = j + 2 if j + 1 < n and pattern[j + 1] in "=!" else j + 1
                    continue
                elif j < n and pattern[j] == "#":
                    end = pattern.find(")", j + 1)
                    if end == -1:
                        return "正则表达式括号不匹配"
                    stack.pop()
                    if stack:
                        _append(stack[-1], _GROUP_MARK)
                    i = end + 1
                    continue
                i = j + 1
                continue
            i += 1
            continue
        if ch == ")":
            if not stack:
                return "正则表达式括号不匹配"
            group = stack.pop()
            if group["cur"] or group["alts"]:
                group["alts"].append(group["cur"])
            j = i + 1
            quantified = False
            # Only an *unbounded* outer repetition (*, +, {m,}) can cause
            # exponential backtracking; a trailing ? or a bounded {m,n} (for
            # example the {3} in \d{1,3}(\.\d{1,3}){3}) is finite and safe.
            repeating = False
            if j < n and pattern[j] in _QUANT_CHARS:
                quantified = True
                repeating = pattern[j] in "*+"
                j += 1
            elif j < n and pattern[j] == "{":
                m = re.match(r"\{(\d+)(?:,(\d*))?\}", pattern[j:])
                if m:
                    quantified = True
                    high = m.group(2)
                    if high == "":
                        repeating = True
                    j += m.end()
            if repeating and group["quant"]:
                return "不允许嵌套量词（分组内已含量词再整体重复，可能导致 ReDoS）"
            if repeating and _alternatives_overlap(group["alts"]):
                return "不允许量词修饰含重叠分支的交替（可能导致 ReDoS）"
            if stack:
                if quantified or group["quant"]:
                    stack[-1]["quant"] = True
                if group["alt"]:
                    stack[-1]["alt"] = True
                _append(stack[-1], _GROUP_MARK)
            i = j
            continue
        if ch == "|":
            if stack:
                stack[-1]["alt"] = True
                stack[-1]["alts"].append(stack[-1]["cur"])
                stack[-1]["cur"] = ""
            i += 1
            continue
        if ch in _QUANT_CHARS:
            if stack:
                stack[-1]["quant"] = True
                _append(stack[-1], ch)
            i += 1
            continue
        if ch == "{" and re.match(r"\{\d+(?:,\d*)?\}", pattern[i:]):
            m = re.match(r"\{\d+(?:,\d*)?\}", pattern[i:])
            if stack:
                stack[-1]["quant"] = True
                _append(stack[-1], "Q")
            i += m.end() if m else 1
            continue
        if stack:
            _append(stack[-1], ch)
        i += 1
    if in_class:
        return "正则表达式字符类未闭合（缺少 ]）"
    if stack:
        return "正则表达式括号不匹配"
    return None


def is_safe_regex(pattern: str) -> bool:
    return regex_safety_error(pattern) is None


def safe_compile(pattern: str, flags: int = 0) -> re.Pattern | None:
    """Compile *pattern* only when it passes the ReDoS guard; None otherwise."""
    if regex_safety_error(pattern) is not None:
        return None
    try:
        return re.compile(pattern, flags)
    except re.error:
        return None
