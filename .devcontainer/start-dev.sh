#!/usr/bin/env bash
set -euo pipefail

LOG_FILE="/tmp/secureflow-dev.log"
PID_FILE="/tmp/secureflow-dev.pid"
PORT="${PORT:-9002}"
HEALTH_URL="http://127.0.0.1:${PORT}/api/health"

if curl -sf "${HEALTH_URL}" >/dev/null 2>&1; then
  echo "✅ SecureFlow dev server is already running at http://localhost:${PORT}"
  exit 0
fi

if [ -f "${PID_FILE}" ] && kill -0 "$(cat "${PID_FILE}")" 2>/dev/null; then
  echo "⏳ SecureFlow dev server startup already in progress (PID $(cat "${PID_FILE}"))..."
else
  echo "🚀 Starting SecureFlow dev server on port ${PORT}..."
  nohup npm run dev >"${LOG_FILE}" 2>&1 < /dev/null &
  echo $! >"${PID_FILE}"
fi

DEV_PID="$(cat "${PID_FILE}")"
for _ in $(seq 1 45); do
  if curl -sf "${HEALTH_URL}" >/dev/null 2>&1; then
    echo "✅ SecureFlow dev server is ready at http://localhost:${PORT} (logs: ${LOG_FILE})"
    exit 0
  fi
  if ! kill -0 "${DEV_PID}" 2>/dev/null; then
    echo "⚠️ Dev server exited unexpectedly. Check ${LOG_FILE} for details."
    exit 1
  fi
  sleep 2
done

echo "ℹ️ Dev server is still warming up in the background (PID ${DEV_PID}, logs: ${LOG_FILE})."
