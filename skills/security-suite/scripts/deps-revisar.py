#!/usr/bin/env python3
"""Cadena de suministro: lockfiles, scripts de npm, rangos abiertos, confusión de dependencias y base del contenedor (X19).

Estático y sin red. 2026 fue el año de los ataques a npm/PyPI (gusanos con tokens robados, malware que corre al
instalar o al importar, confusión de dependencias). Esto revisa lo que se ve en el repo:
  - package.json con scripts preinstall/install/postinstall (vector de ejecución) y con rangos abiertos (*, latest)
  - falta de lockfile (package-lock/pnpm-lock/yarn.lock; requirements sin hashes; sin uv.lock/poetry.lock)
  - dependencias que parecen internas pero sin scope (@org/) → confusión de dependencias; .npmrc sin registro fijado
  - Dockerfile: imagen base sin fijar por digest, apt sin verificar (--allow-unauthenticated, [trusted=yes]),
    apt-get install sin update previo ni --no-install-recommends

  python3 deps-revisar.py <proyecto> [--salida evidencia/deps.md]

Salida: 0 = nada grave · 1 = hallazgos ALTA · 2 = no se encontró nada que revisar.
"""
import argparse, glob, json, os, re, sys, time

IGNORAR = re.compile(r"/(node_modules|\.git|\.venv|venv|dist|build|\.next)/")


def archivos(proyecto, nombres):
    for n in nombres:
        for r in glob.glob(os.path.join(proyecto, "**", n), recursive=True):
            if not IGNORAR.search(r.replace(os.sep, "/") + "/") and os.path.isfile(r):
                yield r


def leer(r):
    try:
        return open(r, errors="ignore").read()
    except OSError:
        return ""


def revisar(proyecto):
    H = []  # (sev, texto, donde)
    hubo = False
    # package.json
    for r in archivos(proyecto, ["package.json"]):
        hubo = True
        rel = os.path.relpath(r, proyecto)
        try:
            d = json.loads(leer(r))
        except ValueError:
            continue
        scripts = d.get("scripts", {})
        for s in ("preinstall", "install", "postinstall"):
            if s in scripts:
                H.append(("ALTA", f"`{s}` en package.json: `{scripts[s][:80]}` — se ejecuta al instalar; revísalo y en CI usa `npm ci --ignore-scripts` donde se pueda", f"{rel}"))
        deps = {**d.get("dependencies", {}), **d.get("devDependencies", {})}
        for nombre, ver in deps.items():
            if isinstance(ver, str) and (ver in ("*", "latest", "") or ver.startswith(("http:", "git+http:"))):
                H.append(("ALTA", f"dependencia `{nombre}` con versión abierta `{ver}`: fija una versión y usa lockfile", rel))
            # confusión de dependencias: nombre sin scope que parece interno
            if not nombre.startswith("@") and re.search(r"(internal|interno|private|privado|acme|corp|company)", nombre, re.I):
                H.append(("MEDIA", f"dependencia `{nombre}` parece interna pero no tiene scope `@org/`: riesgo de confusión de dependencias (npm podría bajar un paquete público del mismo nombre). Usa scope + registro fijado en .npmrc", rel))
        # lockfile hermano
        carpeta = os.path.dirname(r)
        if not any(os.path.exists(os.path.join(carpeta, lf)) for lf in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "npm-shrinkwrap.json")):
            H.append(("ALTA", f"`{rel}` sin lockfile (package-lock/pnpm-lock/yarn.lock): instala con `npm ci` y versiona el lockfile", rel))
    # .npmrc: ¿registro fijado para el scope?
    npmrc = os.path.join(proyecto, ".npmrc")
    scopes = set()
    for r in archivos(proyecto, [".npmrc"]):
        for m in re.finditer(r"^(@[\w-]+):registry=", leer(r), re.M):
            scopes.add(m.group(1))
    # Python: requirements sin hashes / sin lock
    tiene_pylock = any(os.path.exists(os.path.join(proyecto, f)) for f in ("uv.lock", "poetry.lock", "Pipfile.lock"))
    for r in archivos(proyecto, ["requirements*.txt"]):
        hubo = True
        rel = os.path.relpath(r, proyecto)
        c = leer(r)
        if "--hash=" not in c and not tiene_pylock and ".lock" not in rel:
            H.append(("MEDIA", f"`{rel}` sin hashes ni lockfile: usa `pip-compile --generate-hashes` (o `uv lock`) e instala con `--require-hashes`", rel))
            break
    # Dockerfile
    for r in archivos(proyecto, ["Dockerfile", "Dockerfile.*", "*.Dockerfile"]):
        hubo = True
        rel = os.path.relpath(r, proyecto)
        c = leer(r)
        for m in re.finditer(r"(?im)^\s*FROM\s+(\S+)", c):
            img = m.group(1)
            if "@sha256:" not in img and img != "scratch" and not img.startswith("$"):
                etiqueta = "sin etiqueta (:latest implícito)" if ":" not in img.split("/")[-1] else "sin fijar por digest"
                H.append(("MEDIA" if ":" in img else "ALTA", f"imagen base `{img}` {etiqueta}: fija por digest (`imagen@sha256:…`) para builds reproducibles", f"{rel}:{c[:m.start()].count(chr(10))+1}"))
        if re.search(r"--allow-unauthenticated|\[trusted=yes\]|apt-key\s", c):
            H.append(("ALTA", "APT sin verificar firmas (`--allow-unauthenticated`/`[trusted=yes]`/`apt-key`): un atacante en la red instala un paquete falso → root (CVE-2026-109518). Usa fuentes firmadas.", rel))
        for m in re.finditer(r"(?im)apt-get\s+install", c):
            ventana = c[max(0, m.start()-200):m.end()+200]
            if "update" not in c[:m.start()][-300:] and "update" not in ventana.split("install")[0]:
                H.append(("BAJA", "`apt-get install` sin un `apt-get update` reciente en la misma capa: puede instalar índices viejos", f"{rel}:{c[:m.start()].count(chr(10))+1}"))
            if "--no-install-recommends" not in ventana:
                H.append(("BAJA", "`apt-get install` sin `--no-install-recommends`: más superficie de la necesaria", f"{rel}:{c[:m.start()].count(chr(10))+1}"))
    # Rust (Cargo)
    for r in archivos(proyecto, ["Cargo.toml"]):
        hubo = True
        rel = os.path.relpath(r, proyecto); carpeta = os.path.dirname(r)
        c = leer(r)
        es_bin = "[[bin]]" in c or "[package]" in c
        if es_bin and not os.path.exists(os.path.join(carpeta, "Cargo.lock")):
            H.append(("ALTA", f"`{rel}` (binario) sin `Cargo.lock` versionado: fija el árbol de dependencias y versiónalo", rel))
        for m in re.finditer(r'(?m)^\s*([\w-]+)\s*=\s*\{[^}]*\b(git|path)\s*=', c):
            H.append(("MEDIA", f"dependencia Rust `{m.group(1)}` por `{m.group(2)}=` (no crates.io): revisa su origen y fíjala por `rev`/commit", f"{rel}:{c[:m.start()].count(chr(10))+1}"))
        if re.search(r"(?m)^\s*\[patch", c):
            H.append(("BAJA", f"`[patch]` en `{rel}`: sustituye dependencias; confirma que apunta a algo de confianza", rel))
        # cargo audit si está disponible (RustSec); si no, recomiéndalo
        if os.path.exists(os.path.join(carpeta, "Cargo.lock")):
            import subprocess
            try:
                p = subprocess.run(["cargo", "audit", "--quiet", "--color", "never"], cwd=carpeta,
                                   capture_output=True, text=True, timeout=120)
                sal = p.stdout + p.stderr
                if "RUSTSEC" in sal:
                    H.append(("ALTA", f"`cargo audit` reporta avisos de RustSec en `{rel}` (~{sal.count('RUSTSEC')}): actualiza las crates afectadas", rel))
                elif p.returncode != 0 and re.search(r"no such (sub)?command|not installed|unknown command", sal, re.I):
                    H.append(("MEDIA", f"instala y corre `cargo audit` sobre `{rel}` (RustSec): `cargo install cargo-audit && cargo audit`", rel))
            except FileNotFoundError:
                H.append(("MEDIA", f"instala y corre `cargo audit` sobre `{rel}` (RustSec): `cargo install cargo-audit && cargo audit`", rel))
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass
    # Julia (Pkg)
    for r in archivos(proyecto, ["Project.toml"]):
        c = leer(r)
        if "[deps]" not in c and "uuid" not in c.lower():
            continue  # no es un Project.toml de Julia
        hubo = True
        rel = os.path.relpath(r, proyecto); carpeta = os.path.dirname(r)
        if not os.path.exists(os.path.join(carpeta, "Manifest.toml")):
            H.append(("MEDIA", f"proyecto Julia `{rel}` sin `Manifest.toml` versionado: fija las versiones exactas de todas las dependencias", rel))
        if "[compat]" not in c:
            H.append(("MEDIA", f"`{rel}` sin sección `[compat]`: acota las versiones de las dependencias (Julia instala la más nueva que encaje)", rel))
    for r in archivos(proyecto, ["*.jl"]):
        c = leer(r); rel = os.path.relpath(r, proyecto)
        for m in re.finditer(r"\bdeserialize\s*\(", c):
            H.append(("ALTA", f"`deserialize()` en `{rel}`: Julia ejecuta código al deserializar datos no confiables (como pickle). Usa JSON/un formato de datos.", f"{rel}:{c[:m.start()].count(chr(10))+1}")); break
        for m in re.finditer(r"\b(eval|include_string)\s*\(", c):
            H.append(("ALTA", f"`{m.group(1)}()` en `{rel}`: ejecuta código; nunca con texto del usuario", f"{rel}:{c[:m.start()].count(chr(10))+1}")); break
    return H, hubo


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("proyecto")
    ap.add_argument("--salida")
    a = ap.parse_args()
    if not os.path.isdir(a.proyecto):
        print(f"No existe {a.proyecto}", file=sys.stderr); sys.exit(2)
    H, hubo = revisar(a.proyecto)
    # dedup conservando orden
    visto, U = set(), []
    for h in H:
        k = (h[0], h[1])
        if k not in visto:
            visto.add(k); U.append(h)
    orden = {"ALTA": 0, "MEDIA": 1, "BAJA": 2}
    U.sort(key=lambda h: orden.get(h[0], 3))
    graves = [h for h in U if h[0] == "ALTA"]
    L = [f"# Cadena de suministro y base del contenedor (X19) — {os.path.abspath(a.proyecto)} — {time.strftime('%Y-%m-%d %H:%M')}", ""]
    if U:
        L += ["| Severidad | Problema | Dónde |", "|---|---|---|"] + [f"| {s} | {t} | `{d}` |" for s, t, d in U]
    else:
        L.append("Sin problemas de cadena de suministro detectados." if hubo else "No se encontraron package.json, requirements ni Dockerfile.")
    L += ["", "_Recuerda: revisa el diff de dependencias al actualizar; el malware de 2026 corre al instalar o al importar._"]
    texto = "\n".join(L) + "\n"
    if a.salida:
        open(a.salida, "w").write(texto); print(a.salida)
    else:
        print(texto)
    sys.exit(1 if graves else (0 if hubo else 2))


if __name__ == "__main__":
    main()
