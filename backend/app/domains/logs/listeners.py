"""Collectors for the logs domain: Syslog UDP/TCP listeners and their manager.

Sockets run in daemon threads; persistence is delegated to the service module
via lazy imports to avoid circular imports. Log payloads are treated as inert
text only. A failed parse never tears down a listener.
"""
from __future__ import annotations

import errno
import logging
import os
import socket
import threading
from typing import Iterable

logger = logging.getLogger("ndr.logs.listeners")

RECV_SIZE = 65535
MAX_TCP_BUFFER = 8 * 1024 * 1024


class PortInUseError(OSError):
    """The requested bind address/port is already in use."""


def _is_addr_in_use(exc: BaseException) -> bool:
    if isinstance(exc, PortInUseError):
        return True
    if getattr(exc, "errno", None) in (errno.EADDRINUSE,):
        return True
    if getattr(exc, "winerror", None) == 10048:
        return True
    return False


def _hosts_overlap(host_a: str, host_b: str) -> bool:
    a = (host_a or "0.0.0.0").strip().lower()
    b = (host_b or "0.0.0.0").strip().lower()
    wildcards = {"", "0.0.0.0", "::", "0:0:0:0:0:0:0:0", "*"}
    if a == b:
        return True
    if a in wildcards or b in wildcards:
        return True
    if {a, b} & {"localhost", "127.0.0.1", "::1"}:
        return True
    return False


def _bind_socket(bind_host: str, port: int, socktype: int) -> socket.socket:
    host = (bind_host or "0.0.0.0").strip() or "0.0.0.0"
    try:
        infos = socket.getaddrinfo(host, port, 0, socktype, 0, socket.AI_PASSIVE)
    except socket.gaierror as exc:
        raise OSError(f"无法解析监听地址 {host}: {exc}") from exc
    infos = sorted(infos, key=lambda item: 0 if item[0] == socket.AF_INET else 1)
    last_exc: OSError | None = None
    for family, stype, proto, _canon, sockaddr in infos:
        sock = socket.socket(family, stype, proto)
        try:
            if socktype == socket.SOCK_STREAM and os.name != "nt":
                # On Windows SO_REUSEADDR allows hijacking a bound port, so it is
                # deliberately not set there (SO_EXCLUSIVEADDRUSE is the default).
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(sockaddr)
            return sock
        except OSError as exc:
            last_exc = exc
            try:
                sock.close()
            except OSError:
                pass
    if last_exc is not None:
        raise last_exc
    raise OSError(f"无法绑定 {host}:{port}")


def _split_lines(text: str) -> list[str]:
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _split_tcp_frames(buffer: bytes) -> tuple[list[bytes], bytes]:
    """Split a TCP stream into syslog frames.

    Supports newline-delimited framing and RFC 6587 octet counting
    (length SP message). Incomplete trailing data is returned as rest.
    """
    frames: list[bytes] = []
    i = 0
    n = len(buffer)
    while i < n:
        # RFC 6587 octet counting: up to 6 digits followed by a space.
        j = i
        while j < n and 48 <= buffer[j] <= 57 and j - i < 6:
            j += 1
        if j > i and j < n and buffer[j] == 32:
            length = int(buffer[i:j])
            start = j + 1
            if length <= 0:
                i = start
                continue
            if n - start < length:
                break
            frame = buffer[start:start + length]
            if frame.strip():
                frames.append(frame)
            i = start + length
            # Tolerate a trailing newline after an octet-counted frame.
            if i < n and buffer[i] == 10:
                i += 1
            continue
        idx = buffer.find(b"\n", i)
        if idx == -1:
            break
        frame = buffer[i:idx].rstrip(b"\r")
        if frame.strip():
            frames.append(frame)
        i = idx + 1
    return frames, buffer[i:]


class _BaseListener:
    kind = "base"

    def __init__(self, manager: "ListenerManager", source_id: int, bind_host: str, port: int) -> None:
        self.manager = manager
        self.source_id = int(source_id)
        self.bind_host = bind_host
        self.port = int(port)
        self.stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None

    def is_alive(self) -> bool:
        thread = self._thread
        return bool(thread is not None and thread.is_alive() and not self.stop_event.is_set())

    def start(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def stop(self) -> None:
        self.stop_event.set()
        sock = self._sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3.0)

    def _dispatch(self, messages: Iterable[str]) -> None:
        msgs = [m for m in messages if m and m.strip()]
        if msgs:
            self.manager.dispatch(self.source_id, msgs)

    def _close_sock(self) -> None:
        sock = self._sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


class UdpListener(_BaseListener):
    kind = "syslog_udp"

    def start(self) -> None:
        sock = _bind_socket(self.bind_host, self.port, socket.SOCK_DGRAM)
        sock.settimeout(0.3)
        self._sock = sock
        self._thread = threading.Thread(
            target=self._run, name=f"ndr-log-udp-{self.source_id}", daemon=True
        )
        self._thread.start()

    def _run(self) -> None:
        try:
            while not self.stop_event.is_set():
                sock = self._sock
                if sock is None:
                    break
                try:
                    data, _addr = sock.recvfrom(RECV_SIZE)
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    # Windows reports ICMP port-unreachable as WSAECONNRESET.
                    continue
                except OSError as exc:
                    if self.stop_event.is_set() or _is_addr_in_use(exc):
                        break
                    self.manager.report_error(self.source_id, f"UDP 监听错误: {exc}")
                    break
                if not data:
                    continue
                text = data.decode("utf-8", errors="replace")
                lines = [ln for ln in _split_lines(text) if ln.strip()]
                if lines:
                    self._dispatch(lines)
        except Exception as exc:  # noqa: BLE001 - keep the listener contract robust
            if not self.stop_event.is_set():
                logger.exception("UDP listener %s crashed", self.source_id)
                self.manager.report_error(self.source_id, f"UDP 监听异常: {exc}")
        finally:
            self._close_sock()


class TcpListener(_BaseListener):
    kind = "syslog_tcp"

    def __init__(self, manager: "ListenerManager", source_id: int, bind_host: str, port: int) -> None:
        super().__init__(manager, source_id, bind_host, port)
        self._conns: set[socket.socket] = set()
        self._conn_threads: set[threading.Thread] = set()
        self._conn_lock = threading.Lock()

    def start(self) -> None:
        sock = _bind_socket(self.bind_host, self.port, socket.SOCK_STREAM)
        try:
            sock.listen(64)
            sock.settimeout(0.3)
        except OSError:
            try:
                sock.close()
            except OSError:
                pass
            raise
        self._sock = sock
        self._thread = threading.Thread(
            target=self._accept_loop, name=f"ndr-log-tcp-{self.source_id}", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        sock = self._sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        with self._conn_lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.close()
            except OSError:
                pass
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3.0)
        with self._conn_lock:
            conn_threads = list(self._conn_threads)
        for t in conn_threads:
            if t is not threading.current_thread():
                t.join(timeout=1.0)

    def _accept_loop(self) -> None:
        try:
            while not self.stop_event.is_set():
                sock = self._sock
                if sock is None:
                    break
                try:
                    conn, _addr = sock.accept()
                except socket.timeout:
                    continue
                except OSError as exc:
                    if self.stop_event.is_set():
                        break
                    self.manager.report_error(self.source_id, f"TCP 监听错误: {exc}")
                    break
                conn.settimeout(0.3)
                with self._conn_lock:
                    self._conns.add(conn)
                t = threading.Thread(
                    target=self._handle_conn, args=(conn,),
                    name=f"ndr-log-tcp-{self.source_id}-conn", daemon=True,
                )
                with self._conn_lock:
                    self._conn_threads.add(t)
                t.start()
        except Exception as exc:  # noqa: BLE001
            if not self.stop_event.is_set():
                logger.exception("TCP accept loop %s crashed", self.source_id)
                self.manager.report_error(self.source_id, f"TCP 监听异常: {exc}")
        finally:
            self._cleanup()

    def _cleanup(self) -> None:
        with self._conn_lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.close()
            except OSError:
                pass
        self._close_sock()
        with self._conn_lock:
            self._conns.clear()

    def _handle_conn(self, conn: socket.socket) -> None:
        buf = b""
        try:
            while not self.stop_event.is_set():
                try:
                    data = conn.recv(RECV_SIZE)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    if buf.strip():
                        text = buf.decode("utf-8", errors="replace")
                        lines = [ln for ln in _split_lines(text) if ln.strip()]
                        if lines:
                            self._dispatch(lines)
                    buf = b""
                    break
                buf += data
                if len(buf) > MAX_TCP_BUFFER:
                    # Defensive cap: flush whatever is buffered as raw lines.
                    text = buf.decode("utf-8", errors="replace")
                    lines = [ln for ln in _split_lines(text) if ln.strip()]
                    if lines:
                        self._dispatch(lines)
                    buf = b""
                    continue
                frames, buf = _split_tcp_frames(buf)
                if frames:
                    msgs: list[str] = []
                    for frame in frames:
                        text = frame.decode("utf-8", errors="replace")
                        msgs.extend(ln for ln in _split_lines(text) if ln.strip())
                    if msgs:
                        self._dispatch(msgs)
        except Exception as exc:  # noqa: BLE001
            if not self.stop_event.is_set():
                logger.exception("TCP connection handler failed for source %s", self.source_id)
                self.manager.report_error(self.source_id, f"TCP 连接处理异常: {exc}")
        finally:
            try:
                conn.close()
            except OSError:
                pass
            with self._conn_lock:
                self._conns.discard(conn)
                self._conn_threads.discard(threading.current_thread())


class ListenerManager:
    """Owns the running UDP/TCP listeners and per-source file offsets."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._listeners: dict[int, _BaseListener] = {}
        self._file_offsets: dict[int, int] = {}

    def is_running(self, source_id: int) -> bool:
        with self._lock:
            listener = self._listeners.get(int(source_id))
            return bool(listener is not None and listener.is_alive())

    def running_ports(self) -> list[tuple[int, str, int]]:
        with self._lock:
            return [(sid, l.bind_host, l.port) for sid, l in self._listeners.items() if l.is_alive()]

    def _check_port(
        self, source_id: int, bind_host: str, port: int, kind: str | None = None
    ) -> None:
        for sid, listener in self._listeners.items():
            if sid == int(source_id):
                continue
            # UDP and TCP are independent transports: a Syslog UDP source and a
            # Syslog TCP source may legally share the same numeric port (e.g. 5514).
            if kind is not None and listener.kind != kind:
                continue
            if listener.port == int(port) and listener.is_alive() and _hosts_overlap(listener.bind_host, bind_host):
                raise PortInUseError(f"端口 {port} 已被日志源 #{sid} 占用")

    def _start(self, source_id: int, cls: type[_BaseListener], bind_host: str, port: int) -> None:
        source_id = int(source_id)
        with self._lock:
            existing = self._listeners.get(source_id)
            if existing is not None:
                if existing.is_alive():
                    return
                self._listeners.pop(source_id, None)
                try:
                    existing.stop()
                except Exception:  # pragma: no cover - defensive
                    pass
            self._check_port(source_id, bind_host, port, kind=getattr(cls, "kind", None))
            listener = cls(self, source_id, bind_host, port)
            try:
                listener.start()
            except OSError as exc:
                try:
                    listener.stop()
                except Exception:  # pragma: no cover
                    pass
                if _is_addr_in_use(exc):
                    raise PortInUseError(f"端口 {port} 已被占用（{bind_host}）") from exc
                raise
            self._listeners[source_id] = listener
            self._file_offsets.pop(source_id, None)

    def start_udp(self, source_id: int, bind_host: str, port: int) -> None:
        self._start(source_id, UdpListener, bind_host, port)

    def start_tcp(self, source_id: int, bind_host: str, port: int) -> None:
        self._start(source_id, TcpListener, bind_host, port)

    def stop(self, source_id: int) -> bool:
        with self._lock:
            listener = self._listeners.pop(int(source_id), None)
            self._file_offsets.pop(int(source_id), None)
        if listener is not None:
            try:
                listener.stop()
            except Exception:  # pragma: no cover - defensive
                logger.exception("error while stopping listener %s", source_id)
            return True
        return False

    def stop_all(self) -> None:
        with self._lock:
            listeners = list(self._listeners.values())
            self._listeners.clear()
            self._file_offsets.clear()
        for listener in listeners:
            try:
                listener.stop()
            except Exception:  # pragma: no cover - defensive
                logger.exception("error while stopping listener %s", listener.source_id)

    # -- callbacks into service ------------------------------------------------
    def dispatch(self, source_id: int, messages: list[str]) -> None:
        try:
            from . import service

            service.ingest_from_listener(source_id, messages)
        except Exception:  # noqa: BLE001
            logger.exception("failed to ingest %d log message(s) for source %s", len(messages), source_id)

    def report_error(self, source_id: int, message: str) -> None:
        try:
            from . import service

            service.mark_listener_error(source_id, message)
        except Exception:  # noqa: BLE001
            logger.exception("failed to mark source %s as error", source_id)

    # -- file offsets -----------------------------------------------------------
    def set_file_offset(self, source_id: int, offset: int) -> None:
        with self._lock:
            self._file_offsets[int(source_id)] = max(0, int(offset))

    def get_file_offset(self, source_id: int) -> int | None:
        with self._lock:
            return self._file_offsets.get(int(source_id))

    def reset_file_offset(self, source_id: int) -> None:
        with self._lock:
            self._file_offsets.pop(int(source_id), None)


manager = ListenerManager()
