#!/bin/sh
set -e

echo "Aplicando migraciones de Alembic..."

attempt=1
max_attempts=10

until alembic upgrade head; do
  if [ "$attempt" -ge "$max_attempts" ]; then
    echo "No se pudieron aplicar las migraciones despues de $max_attempts intentos. Abortando."
    exit 1
  fi
  echo "Intento $attempt/$max_attempts fallo, reintentando en 2s..."
  attempt=$((attempt + 1))
  sleep 2
done

echo "Migraciones aplicadas correctamente."

exec uvicorn app.main:app --host "${HOST}" --port 8000
