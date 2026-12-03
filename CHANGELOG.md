# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es/). Versiones [SemVer](https://semver.org/lang/es/).

## [1.5.0] — 2026-12-03

### Agregado — Rust, Julia y Next.js (stacks que el usuario usa a diario)
- **Rust (Cargo)** en `deps-revisar.py`: `Cargo.lock` en binarios, dependencias por `git=`/`path=`, `[patch]`, y
  `cargo audit` (RustSec) si está instalado, o lo recomienda.
- **Julia (Pkg)** en `deps-revisar.py`: `Manifest.toml` y `[compat]`, y `deserialize`/`eval`/`include_string` sobre
  datos del usuario (ejecutan código). Referencia a security.julialang.org (p. ej. CR/LF en HTTP.jl < 2.4.0).
- **Next.js**: regla de semgrep `next-svg-peligroso` (`dangerouslyAllowSVG: true`) y sección en la plantilla con los
  CVEs de 2026 (RCE por SVG, bypass de middleware CVE-2026-64642, versión segura ≥ 16.4.5 / 15.5.29).
- X19 ampliado a estos ecosistemas; pruebas en `probar-deps.sh` y `probar-semgrep.sh`.

### Contexto
Incorpora avisos recientes: CVEs críticos de Next.js en 2026 (SVG/imagen, middleware), RustSec (bytes/lru/thrift/
wasmtime) y la base de avisos de Julia (HTTP.jl, paquetes `_jll`).

## [1.4.0] — 2026-12-03

### Agregado — más clases de ataque (cada una con reglas/pruebas)
- **X14 Toma de cuenta por flujos de auth**: recuperación de contraseña, OAuth/SSO (`redirect_uri`, `state`, PKCE,
  `email_verified`), fijación de sesión. Prueba en vivo con `flujo.py`.
- **9 NoSQL**: inyección de operadores de Mongo (`$ne`/`$where`) desde el cuerpo; regla `nosql-injection-js`.
- **X15 Prototype pollution** (Node): `_.merge`/`defaultsDeep`/`_.set` con datos del usuario; regla `prototype-pollution-js`.
- **X16 SSTI**: plantillas construidas con datos del usuario (Jinja2/Handlebars/EJS/Pug); reglas `ssti-py`/`ssti-js`;
  prueba en vivo `{{7*7}}`.
- **X17 Inyección de fórmulas en exportaciones** (CSV/XLSX).
- **X18 ReDoS**: regex del usuario o backtracking catastrófico; regla `redos-regex-del-usuario`.
- **X19 Cadena de suministro y base del contenedor**: `scripts/deps-revisar.py` (scripts de npm, rangos abiertos,
  lockfiles, confusión de dependencias, imagen base sin digest, APT sin verificar — CVE-2026-109518). Cableado en
  ci-estatico.sh y en la Fase 1.
- **BFLA + inventario de API** (ampliación del chequeo 4).

### Contexto
Incorpora las amenazas de 2026: ola de ataques a la cadena de suministro de npm (gusanos con tokens de publicación
robados, malware que corre al instalar o al importar, confusión de dependencias) y el CVE de APT de Ubuntu.

## [1.3.0] — 2026-11-27

### Agregado
- **GraphQL (X13)**: chequeo nuevo y `scripts/graphql-revisar.py` (estático: introspección, límite de profundidad,
  playground; en vivo, sin extraer datos: introspección y una consulta anidada benigna).
- **Medición de tokens**: `tests/medir-lectura.py` compara el contexto que lee cada auditor entre dos versiones.
  La v1.2 lee **83% menos** que la v1.1 (`docs/medicion-tokens.md`).
- **Fixture Django + DRF** (`tests/crear-fixture-django.sh`, `tests/esperado-django.json`), con corrida real de los
  3 auditores calificada 20/20 (`docs/ejemplo-django.md`). Tercer stack, para comprobar que los auditores generalizan.
- **Pentest en vivo en CI** (`tests/probar-pentest-vivo.sh` + job `pentest-vivo`): levanta el fixture FastAPI y corre
  las herramientas en vivo.
- **GitHub Action reutilizable** (`action.yml` + `scripts/ci-estatico.sh`, `docs/accion-ci.md`): barrera de CI sin
  modelo (secretos, reglas de semgrep, Supabase, GraphQL).

### Corregido
- `calificar.py`: ya no excluye una sección por mencionar «trampas» de pasada; separa tokens nuevos de la caché leída.
- `medir-lectura.py`: detecta una ref de git faltante (checkout shallow) y sale 2 en vez de dar un resultado engañoso.

## [1.2.0] — 2026-11-26

### Agregado
- Menos tokens: `resumir-escaneo.py` (escaneo-compacto.md), `chequeos.py` (cada agente lee solo sus chequeos),
  guías OWASP a demanda (`owasp/INDICE.md`), modo `incremental` (`cambios-desde.py`) y presupuesto `economico`.
- `supabase-rls.py`: RLS, `using (true)`, rol desde `user_metadata`, service_role pública; en vivo cuenta filas.
- 8 reglas nuevas de semgrep (precio del cliente, IDOR Supabase/Prisma, redirect abierto, service_role pública,
  webhook en Next.js), más el open redirect del lado del cliente.
- Medición de calidad: `tests/calificar.py` (recall, trampas, secretos filtrados, tokens).
- Fixture Next.js + Supabase + Stripe; plantillas de arreglo para Next.js y Express.

## [1.1.0] — 2026-11-26

### Agregado
- Los 15 ataques típicos a una app hecha con IA: X10 webhooks de pago, X11 funciones con LLM, X12 respaldos contra
  ransomware; ajustes a 11 (códigos cortos), X4 (precio y cupones) y X6 (logs fuera del servidor).
- `webhook-falso.py`, reglas propias de semgrep (corren sin red) y modo `rapido-ia` (`rapido-app-ia.md`).

## [1.0.0] — 2026-11-26

- Versión inicial: 20 chequeos + extras, 3 auditores, pentester, verificador, diagnóstico y tratamiento.
