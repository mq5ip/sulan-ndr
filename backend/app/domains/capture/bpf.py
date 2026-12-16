"""A small, safe BPF-style filter compiler (subset of tcpdump syntax).

Supported: host/net/port/portrange with optional src/dst qualifier,
protocol primitives (ip, ip6, tcp, udp, icmp, icmp6, arp), boolean operators
(and, or, not, &&, ||, !) and parentheses.  Anything else raises BPFError so
the API can answer 422 instead of silently ignoring a filter.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Callable

from .packet import Packet


class BPFError(ValueError):
    """Raised when the BPF filter expression is invalid or unsupported."""


Predicate = Callable[[Packet], bool]

_TOKEN_RE = re.compile(r"\s*(\(|\)|&&|\|\||[^\s()]+)")


def _tokenize(expr: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    n = len(expr)
    while pos < n:
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            break
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


def _norm_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise BPFError(f"invalid IP address in BPF filter: {value}") from exc


def _match_ip(packet: Packet, ip: str, direction: str) -> bool:
    if direction in ("src", "any") and packet.src_ip == ip:
        return True
    if direction in ("dst", "any") and packet.dst_ip == ip:
        return True
    return False


def _match_net(packet: Packet, net: ipaddress._BaseNetwork, direction: str) -> bool:
    for addr in (packet.src_ip, packet.dst_ip):
        if addr is None:
            continue
        if direction == "src" and addr != packet.src_ip:
            continue
        if direction == "dst" and addr != packet.dst_ip:
            continue
        try:
            if ipaddress.ip_address(addr) in net:
                return True
        except ValueError:
            continue
    return False


def _match_port(packet: Packet, port: int, direction: str) -> bool:
    if packet.protocol not in ("TCP", "UDP"):
        return False
    if direction in ("src", "any") and packet.src_port == port:
        return True
    if direction in ("dst", "any") and packet.dst_port == port:
        return True
    return False


def _match_portrange(packet: Packet, lo: int, hi: int, direction: str) -> bool:
    if packet.protocol not in ("TCP", "UDP"):
        return False
    for port, ok in (
        (packet.src_port, direction in ("src", "any")),
        (packet.dst_port, direction in ("dst", "any")),
    ):
        if ok and lo <= port <= hi:
            return True
    return False


def _proto_pred(name: str) -> Predicate:
    if name == "ip":
        return lambda p: p.ip_version == 4
    if name == "ip6":
        return lambda p: p.ip_version == 6
    if name == "tcp":
        return lambda p: p.protocol == "TCP"
    if name == "udp":
        return lambda p: p.protocol == "UDP"
    if name == "icmp":
        return lambda p: p.protocol == "ICMP" and p.ip_version == 4
    if name == "icmp6":
        return lambda p: p.protocol == "ICMP" and p.ip_version == 6
    if name == "arp":
        return lambda p: p.protocol == "ARP"
    raise BPFError(f"unsupported protocol in BPF filter: {name}")


_PROTO_WORDS = {"ip", "ip6", "tcp", "udp", "icmp", "icmp6", "arp"}


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def next(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> Predicate:
        if not self.tokens:
            return lambda p: True
        pred = self.parse_or()
        if self.peek() is not None:
            raise BPFError(f"unexpected token in BPF filter: {self.peek()!r}")
        return pred

    def parse_or(self) -> Predicate:
        left = self.parse_and()
        while (tok := self.peek()) is not None and tok.lower() in ("or", "||"):
            self.next()
            right = self.parse_and()
            left = (lambda a, b: lambda p: a(p) or b(p))(left, right)
        return left

    def parse_and(self) -> Predicate:
        left = self.parse_not()
        while (tok := self.peek()) is not None and tok.lower() in ("and", "&&"):
            self.next()
            right = self.parse_not()
            left = (lambda a, b: lambda p: a(p) and b(p))(left, right)
        return left

    def parse_not(self) -> Predicate:
        tok = self.peek()
        if tok is not None and tok.lower() in ("not", "!"):
            self.next()
            inner = self.parse_not()
            return lambda p: not inner(p)
        return self.parse_atom()

    def parse_atom(self) -> Predicate:
        tok = self.peek()
        if tok is None:
            raise BPFError("unexpected end of BPF filter")
        if tok == "(":
            self.next()
            inner = self.parse_or()
            closing = self.peek()
            if closing != ")":
                raise BPFError("unbalanced parentheses in BPF filter")
            self.next()
            return inner
        if tok == ")":
            raise BPFError("unbalanced parentheses in BPF filter")
        return self.parse_primitive()

    def parse_primitive(self) -> Predicate:
        tok = self.next()
        word = tok.lower()
        direction = "any"
        if word in ("src", "dst"):
            direction = word
            nxt = self.peek()
            if nxt is None:
                raise BPFError(f"missing keyword after {word!r} in BPF filter")
            if nxt.lower() in ("or", "and"):  # e.g. "src or dst host x" -> unsupported
                raise BPFError("combined src/dst qualifiers are not supported")
            word = self.next().lower()
        if word in _PROTO_WORDS:
            proto = _proto_pred(word)
            nxt = self.peek()
            if nxt is not None and nxt.lower() in ("port", "portrange", "host", "net"):
                rest = self.parse_primitive()
                return lambda p: proto(p) and rest(p)
            return proto
        if word == "host":
            ip = _norm_ip(self._need("host"))
            return lambda p: _match_ip(p, ip, direction)
        if word == "net":
            value = self._need("net")
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise BPFError(f"invalid network in BPF filter: {value}") from exc
            return lambda p: _match_net(p, net, direction)
        if word == "port":
            value = self._need("port")
            if not value.isdigit() or not (0 <= int(value) <= 65535):
                raise BPFError(f"invalid port in BPF filter: {value}")
            port = int(value)
            return lambda p: _match_port(p, port, direction)
        if word == "portrange":
            value = self._need("portrange")
            m = re.fullmatch(r"(\d+)-(\d+)", value)
            if not m:
                raise BPFError(f"invalid port range in BPF filter: {value}")
            lo, hi = int(m.group(1)), int(m.group(2))
            if lo > hi or hi > 65535:
                raise BPFError(f"invalid port range in BPF filter: {value}")
            return lambda p: _match_portrange(p, lo, hi, direction)
        raise BPFError(f"unsupported BPF filter primitive: {tok!r}")

    def _need(self, what: str) -> str:
        tok = self.peek()
        if tok is None or tok in ("(", ")", "&&", "||") or tok.lower() in ("and", "or", "not"):
            raise BPFError(f"missing argument after {what!r} in BPF filter")
        self.next()
        return tok


def compile_bpf(expr: str | None) -> Predicate:
    """Compile a BPF-ish expression into a predicate; empty -> match everything."""
    if expr is None:
        return lambda p: True
    text = expr.strip()
    if not text:
        return lambda p: True
    tokens = _tokenize(text)
    return _Parser(tokens).parse()


def match_bpf(expr: str | None, packet: Packet) -> bool:
    return compile_bpf(expr)(packet)
