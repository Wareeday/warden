#!/bin/sh
set -e
# Idempotent: applies migrations; seeds demo data only when the DB is empty (refuses weak passwords in prod).
if [ "${SEED_ON_START:-false}" = "true" ]; then python -m scripts.seed; fi
exec uvicorn app.api.main:app --host 0.0.0.0 --port "${PORT:-8000}" --proxy-headers --forwarded-allow-ips='*'
