#!/usr/bin/env bash
# Arranca un nodo DAG (bulletin board) para la app iOS.
#   ./run_node.sh                 -> HTTPS en el puerto 8000 (por defecto)
#   PORT=8001 ./run_node.sh       -> otro puerto
#   ./run_node.sh --http          -> HTTP plano (solo depuración local)
#   ./run_node.sh -n 192.168.1.20                  -> anuncia la IP de la LAN (móviles/otras máquinas)
#   ./run_node.sh --public-addr host.example:8000  -> dirección pública anunciada (servidor)
#   PORT=8001 ./run_node.sh -b localhost:8000      -> segundo nodo, se une al primero y replica
#   ./run_node.sh --identity-dir /ruta/clave       -> identidad TLS en otro directorio
#      (por defecto dag/.node_identity/<puerto>/: se crea la primera vez y se reutiliza;
#       su pin SHA-256 se imprime al arrancar y se anuncia en /identity)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="$HERE/.venv"
PORT="${PORT:-8000}"

if [ ! -x "$VENV/bin/python" ]; then
  echo "[run_node] creando venv en $VENV"
  python3 -m venv "$VENV"
fi

# Reinstala solo si requirements.txt cambió desde la última instalación.
STAMP="$VENV/.requirements.sha"
CUR_SHA="$(shasum -a 256 "$HERE/requirements.txt" | awk '{print $1}')"
if [ ! -f "$STAMP" ] || [ "$(cat "$STAMP")" != "$CUR_SHA" ]; then
  echo "[run_node] instalando dependencias"
  "$VENV/bin/pip" install --quiet --upgrade pip
  "$VENV/bin/pip" install --quiet -r "$HERE/requirements.txt"
  echo "$CUR_SHA" > "$STAMP"
fi

cd "$HERE"
exec "$VENV/bin/python" dag/main.py -p "$PORT" "$@"
