#!/usr/bin/env bash
# Prueba de deps-revisar.py (X19 cadena de suministro): marca un proyecto vulnerable, pasa uno limpio.
set -uo pipefail
R="$(cd "$(dirname "$0")/.." && pwd)"; S="$R/skills/security-suite/scripts/deps-revisar.py"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fallas=0
chk() { [ "$2" = "$3" ] && echo "✅ $1" || { echo "❌ $1 (salió $2, esperaba $3)"; fallas=$((fallas+1)); }; }
tiene() { grep -q -- "$2" "$1" && echo "✅ $3" || { echo "❌ $3"; fallas=$((fallas+1)); }; }

mkdir -p "$T/mal" "$T/bien" "$T/vacio"
cat > "$T/mal/package.json" <<'EOF'
{"name":"app","dependencies":{"express":"*","x":"latest","interno-utils":"1.0.0"},"scripts":{"postinstall":"node setup.js"}}
EOF
cat > "$T/mal/Dockerfile" <<'EOF'
FROM node:20
RUN apt-get install -y --allow-unauthenticated curl
EOF
cat > "$T/bien/package.json" <<'EOF'
{"name":"app","dependencies":{"express":"4.19.2","@acme/ui":"1.2.3"},"scripts":{"build":"tsc"}}
EOF
echo '{"lockfileVersion":3}' > "$T/bien/package-lock.json"
cat > "$T/bien/Dockerfile" <<'EOF'
FROM node:20.18.1@sha256:abc
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
EOF

python3 "$S" "$T/mal" --salida "$T/mal.md" >/dev/null; chk "proyecto vulnerable: ALTA (1)" "$?" 1
tiene "$T/mal.md" "postinstall" "detecta el script postinstall de npm"
tiene "$T/mal.md" "versión abierta" "detecta versiones abiertas (* / latest)"
tiene "$T/mal.md" "sin lockfile" "detecta la falta de lockfile"
tiene "$T/mal.md" "CVE-2026-109518" "detecta APT sin verificar"
tiene "$T/mal.md" "confusión de dependencias" "detecta la dependencia interna sin scope"
tiene "$T/mal.md" "sin fijar por digest" "detecta la imagen base sin digest"
python3 "$S" "$T/bien" >/dev/null; chk "proyecto limpio: 0" "$?" 0
python3 "$S" "$T/vacio" >/dev/null; chk "sin package.json/Dockerfile: 2" "$?" 2
exit $fallas
