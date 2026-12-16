#!/usr/bin/env sh
# Sulan NDR probe launcher (used by the packaged installer and systemd unit).
# Usage:
#   ./run_probe.sh enroll        # uses PROBE_ENROLL_TOKEN_FILE / NDR_ENROLL_TOKEN / PROBE_NAME
#   ./run_probe.sh run           # foreground agent loop (captures, queues, uploads)
#   ./run_probe.sh once          # one capture+upload cycle then exit
#   ./run_probe.sh status        # local queue/config status as JSON
# Extra arguments are passed through to the probe CLI.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ENTRY="$SCRIPT_DIR/probe_entry.py"
ENV_FILE="${PROBE_ENV_FILE:-$SCRIPT_DIR/probe.env}"
# service env files are root:root 0600 and already loaded by systemd;
# when running manually as root or the probe user they are readable.
if [ -r "$ENV_FILE" ]; then
  # shellcheck disable=SC1090
  . "$ENV_FILE"
fi

: "${PROBE_BACKEND_DIR:?PROBE_BACKEND_DIR is not set (see probe.env.example)}"
: "${PROBE_PYTHON:=python3}"
: "${PROBE_DATA_DIR:=$SCRIPT_DIR/probe_data}"
export PROBE_DATA_DIR
# Backend modules imported by probe_entry (live capture) read NDR_DATA_DIR;
# keep any backend secret file in the probe-owned data dir, not the read-only app tree.
export NDR_DATA_DIR="${NDR_DATA_DIR:-$PROBE_DATA_DIR}"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PROBE_BACKEND_DIR${PYTHONPATH:+:$PYTHONPATH}"

cmd="${1:-run}"
if [ "$#" -gt 0 ]; then shift; fi

if [ "$cmd" = "enroll" ]; then
  if [ -n "${PROBE_CENTER_URL:-}" ]; then set -- --center "$PROBE_CENTER_URL" "$@"; fi
  if [ -n "${PROBE_ENROLL_TOKEN_FILE:-}" ]; then
    set -- --token-file "$PROBE_ENROLL_TOKEN_FILE" "$@";
  elif [ -n "${NDR_ENROLL_TOKEN:-}" ]; then
    : # already exported in the environment; never pass the secret via argv
  elif [ -n "${PROBE_ENROLL_TOKEN:-}" ]; then
    NDR_ENROLL_TOKEN="$PROBE_ENROLL_TOKEN"; export NDR_ENROLL_TOKEN;
  fi
  if [ -n "${PROBE_NAME:-}" ]; then set -- --name "$PROBE_NAME" "$@"; fi
  if [ -n "${PROBE_CAPTURE_INTERFACE:-}" ]; then set -- --capture-interface "$PROBE_CAPTURE_INTERFACE" "$@"; fi
  if [ -n "${PROBE_HOSTNAME:-}" ]; then set -- --hostname "$PROBE_HOSTNAME" "$@"; fi
  if [ -n "${PROBE_GROUP:-}" ]; then set -- --group-name "$PROBE_GROUP" "$@"; fi
  if [ -n "${PROBE_PCAP:-}" ]; then set -- --pcap "$PROBE_PCAP" "$@"; fi
  set -- "$cmd" --data-dir "$PROBE_DATA_DIR" "$@";
elif [ "$cmd" = "run" ] || [ "$cmd" = "once" ]; then
  if [ -n "${PROBE_CENTER_URL:-}" ]; then set -- --center "$PROBE_CENTER_URL" "$@"; fi
  if [ -n "${PROBE_PCAP:-}" ]; then set -- --pcap "$PROBE_PCAP" "$@"; fi
  set -- "$cmd" --data-dir "$PROBE_DATA_DIR" "$@";
elif [ "$cmd" = "status" ]; then
  set -- "$cmd" --data-dir "$PROBE_DATA_DIR" "$@";
else
  set -- "$cmd" "$@";
fi

if [ -f "$ENTRY" ]; then
  exec "$PROBE_PYTHON" -B "$ENTRY" "$@"
fi
exec "$PROBE_PYTHON" -B -m probe "$@"
