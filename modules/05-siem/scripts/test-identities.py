#!/usr/bin/env python3
"""SEM-135: recorrido autenticado de productores y consumidores contra el SIEM real.

Hace login en Identidad con cada cuenta de servicio (svc-*), con la cuenta transitoria
`servicio`, con `admin` y con un analista de prueba, y comprueba la matriz de
roles-permissions.md contra el SIEM levantado con `docker compose up`.

Uso (desde la raiz del repo, con el compose levantado):
    python3 modules/05-siem/scripts/test-identities.py --md /tmp/sem135-matriz.md

Lee las contrasenas de .env. Nunca imprime tokens ni contrasenas.
Cada cuenta hace UN solo login: Identidad bloquea 15 min tras 5 fallos.
Si una cuenta no puede iniciar sesion, sus casos se marcan como OMITIDOS, cuentan
como fallo y el resultado final indica VALIDACION INCOMPLETA (codigo de salida 1).
"""
import argparse
import copy
import datetime
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

SIEM = os.environ.get("SIEM_URL", "http://localhost:8005")
IDENTITY = os.environ.get("IDENTITY_PUBLIC_URL", "http://localhost:8001")
EXAMPLES = "modules/05-siem/contract/examples"

PRODUCERS = [  # cuenta, variable de su contrasena, source permitido, ejemplo de evento
    ("svc-ids", "SERVICE_PASSWORD_IDS", "ids", "grupo_2_ids_ejemplo_propuesto.json"),
    ("svc-honeypot", "SERVICE_PASSWORD_HONEYPOT", "honeypot", "grupo_3_honeypot.json"),
    ("svc-escaner", "SERVICE_PASSWORD_ESCANER", "scanner", "grupo_4_scanner.json"),
    ("svc-pentesting", "SERVICE_PASSWORD_PENTESTING", "pentesting", "grupo_8_pentesting.json"),
]
# Para probar SOURCE_MISMATCH, cada productor envia un evento valido de otro origen.
OTHER = {"ids": "honeypot", "honeypot": "ids", "scanner": "ids", "pentesting": "ids"}


def load_env(path):
    env = {}
    with open(path) as f:
        for line in f:
            m = re.match(r"^([A-Z_][A-Z0-9_]*)=(.*)$", line.strip())
            if m:
                env[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    return env


def call(url, method="GET", token=None, body=None):
    """Devuelve (codigo HTTP, cuerpo JSON o None, cabeceras)."""
    headers = {"Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw, status, hdrs = r.read(), r.status, r.headers
    except urllib.error.HTTPError as e:
        raw, status, hdrs = e.read(), e.code, e.headers
    except urllib.error.URLError as e:
        sys.exit(f"No se puede conectar con {url}: {e.reason}. ¿Está levantado el compose?")
    try:
        parsed = json.loads(raw) if raw else None
    except ValueError:
        parsed = None
    return status, parsed, hdrs


def error_code(body):
    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        return body["error"].get("code")
    return None


def valid_alert_list(body):
    """True si el cuerpo cumple AlertsResponse (openapi.json): {"alerts": [...]} y cada
    alerta es un objeto con alert_id de tipo texto no vacío. Una lista vacía es válida."""
    if not isinstance(body, dict) or not isinstance(body.get("alerts"), list):
        return False
    return all(isinstance(a, dict) and isinstance(a.get("alert_id"), str)
               and a["alert_id"].strip() for a in body["alerts"])


def login(username, password):
    """Un unico intento, sin reintentar. Devuelve (token, None) o (None, motivo)."""
    if not password:
        return None, "contraseña vacía en .env"
    status, body, _ = call(f"{IDENTITY}/auth/login", "POST",
                           body={"username": username, "password": password})
    if status != 200:
        return None, f"login en Identidad devolvió HTTP {status} (no se reintenta)"
    return body["token"], None


def register_analyst():
    username = f"sem135-analista-{secrets.token_hex(4)}"
    password = secrets.token_urlsafe(24)
    status, body, _ = call(f"{IDENTITY}/auth/register", "POST",
                           body={"username": username, "password": password,
                                 "email": f"{username}@ciberurjc.local"})
    if status != 201:
        sys.exit(f"No se pudo registrar el analista de prueba: HTTP {status}")
    return username, body["token"]


def event(example_file, tag):
    with open(os.path.join(EXAMPLES, example_file)) as f:
        ev = json.load(f)
    ev = copy.deepcopy(ev)
    ev["event_id"] = f"SEM-135-{tag}-{uuid.uuid4().hex[:12]}"
    ev["timestamp"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ev


def history_ids(token):
    """Todos los event_id del historico (paginando de 500 en 500)."""
    ids, offset = set(), 0
    while True:
        status, body, _ = call(f"{SIEM}/events?limit=500&offset={offset}", token=token)
        if status != 200:
            sys.exit(f"No se pudo leer el histórico con el analista: HTTP {status}")
        ids.update(e["event_id"] for e in body["events"])
        if body.get("next_offset") is None:
            return ids
        offset = body["next_offset"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--env", default=".env")
    ap.add_argument("--md", help="Guarda la tabla de resultados en Markdown en esta ruta")
    args = ap.parse_args()
    env = load_env(args.env)

    status, _, _ = call(f"{SIEM}/health")
    if status != 200:
        sys.exit(f"El SIEM no responde en /health (HTTP {status})")

    rows = []        # (cuenta, operacion, esperado, obtenido, ok)
    accepted, rejected = [], []
    skipped = []     # (cuenta, motivo, numero de casos omitidos)

    def omit(account, reason, cases):
        skipped.append((account, reason, cases))
        rows.append((account, f"{cases} casos sin ejecutar", "ejecutado",
                     f"OMITIDO: {reason}", False))
        print(f"OMITIDO {account}: {reason}. No se ejecutan sus {cases} casos")

    def check(account, op, expected_status, expected_code, status, body, hdrs=None,
              need_no_store=False):
        code = error_code(body)
        ok = status == expected_status and (expected_code is None or code == expected_code)
        if need_no_store and hdrs is not None:
            ok = ok and "no-store" in (hdrs.get("Cache-Control") or "")
        exp = f"{expected_status}" + (f" {expected_code}" if expected_code else "")
        got = f"{status}" + (f" {code}" if code else "")
        rows.append((account, op, exp, got, ok))
        print(f"{'OK ' if ok else 'MAL'} {account:<22} {op:<36} esperado {exp:<24} obtenido {got}")

    # 1. Sin token
    for method, path in [("POST", "/events"), ("GET", "/events"), ("GET", "/alerts")]:
        body = event("grupo_2_ids_ejemplo_propuesto.json", "notoken") if method == "POST" else None
        s, b, _ = call(f"{SIEM}{path}", method, token=None, body=body)
        check("(sin token)", f"{method} {path}", 401, "UNAUTHENTICATED", s, b)

    # 2. Productores
    producer_tokens = {}  # se reutilizan en el paso 3 (un solo login por cuenta)
    for account, var, source, example in PRODUCERS:
        token, reason = login(account, env.get(var))
        if token is None:
            omit(account, reason, 4)
            continue
        producer_tokens[account] = token
        ev = event(example, source)
        s, b, _ = call(f"{SIEM}/events", "POST", token, ev)
        check(account, f"POST /events (source={source})", 200, None, s, b)
        (accepted if s == 200 else rejected).append(ev["event_id"])

        other = OTHER[source]
        other_example = next(p[3] for p in PRODUCERS if p[2] == other)
        ev2 = event(other_example, f"mismatch-{source}")
        s, b, h = call(f"{SIEM}/events", "POST", token, ev2)
        check(account, f"POST /events (source={other})", 403, "SOURCE_MISMATCH", s, b, h,
              need_no_store=True)
        rejected.append(ev2["event_id"])

        s, b, _ = call(f"{SIEM}/events", token=token)
        check(account, "GET /events", 403, "FORBIDDEN", s, b)
        s, b, _ = call(f"{SIEM}/alerts", token=token)
        check(account, "GET /alerts", 403, "FORBIDDEN", s, b)

    # 3. Consumidor SOAR
    token, reason = login("svc-soar", env.get("SERVICE_PASSWORD_SOAR"))
    if token is None:
        omit("svc-soar", reason, 4)
        omit("svc-honeypot", "sin alert_id: svc-soar no pudo iniciar sesión", 1)
    else:
        ev = event("grupo_2_ids_ejemplo_propuesto.json", "soar")
        s, b, _ = call(f"{SIEM}/events", "POST", token, ev)
        check("svc-soar", "POST /events", 403, "FORBIDDEN", s, b)
        rejected.append(ev["event_id"])
        s, b, _ = call(f"{SIEM}/events", token=token)
        check("svc-soar", "GET /events", 403, "FORBIDDEN", s, b)
        s, b, _ = call(f"{SIEM}/alerts", token=token)
        check("svc-soar", "GET /alerts", 200, None, s, b)

        # El listado debe cumplir AlertsResponse: si no, GET /alerts cuenta como fallo
        # aunque el código sea 200, y el detalle no se prueba con datos dudosos.
        listing_ok = s == 200 and valid_alert_list(b)
        if s == 200 and not listing_ok:
            rows[-1] = rows[-1][:3] + ("200, listado no cumple AlertsResponse", False)
            print("MAL svc-soar GET /alerts no devuelve {\"alerts\": [...]} "
                  "con alert_id de tipo texto")

        # Detalle por alert_id (criterio de roles-permissions.md): se usa una alerta
        # real, preferiblemente generada por un evento aceptado en este recorrido,
        # para que el 403 del productor no pueda confundirse con un 404.
        alerts = b["alerts"] if listing_ok else []
        own = [a for a in alerts if a.get("event_id") in accepted]
        alert_id = (own or alerts or [{}])[0].get("alert_id")
        if not listing_ok:
            omit("svc-soar", "GET /alerts no devolvió un listado válido", 1)
            omit("svc-honeypot", "sin alert_id válido para probar el detalle", 1)
        elif not alert_id:
            omit("svc-soar", "GET /alerts no devolvió ninguna alerta", 1)
            omit("svc-honeypot", "sin alert_id para probar el detalle", 1)
        else:
            detail = f"{SIEM}/alerts/{urllib.parse.quote(alert_id, safe='')}"
            s, b, _ = call(detail, token=token)
            check("svc-soar", "GET /alerts/{id}", 200, None, s, b)
            if s == 200 and (not isinstance(b, dict) or b.get("alert_id") != alert_id):
                rows[-1] = rows[-1][:3] + ("200, alert_id distinto", False)
                print(f"MAL svc-soar GET /alerts/{{id}} devolvió otra alerta")
            hp_token = producer_tokens.get("svc-honeypot")
            if hp_token is None:
                omit("svc-honeypot", "no pudo iniciar sesión en el paso 2", 1)
            else:
                s, b, _ = call(detail, token=hp_token)
                check("svc-honeypot", "GET /alerts/{id}", 403, "FORBIDDEN", s, b)

    # 4. Cuenta transitoria `servicio`: no tiene permisos en el SIEM
    token, reason = login("servicio", env.get("SERVICE_PASSWORD"))
    if token is None:
        omit("servicio (transitoria)", reason, 2)
    else:
        ev = event("grupo_2_ids_ejemplo_propuesto.json", "servicio")
        s, b, _ = call(f"{SIEM}/events", "POST", token, ev)
        check("servicio (transitoria)", "POST /events", 403, "FORBIDDEN", s, b)
        rejected.append(ev["event_id"])
        s, b, _ = call(f"{SIEM}/alerts", token=token)
        check("servicio (transitoria)", "GET /alerts", 403, "FORBIDDEN", s, b)

    # 5. admin
    token, reason = login("admin", env.get("ADMIN_PASSWORD"))
    if token is None:
        omit("admin", reason, 3)
    else:
        ev = event("grupo_2_ids_ejemplo_propuesto.json", "admin")
        s, b, _ = call(f"{SIEM}/events", "POST", token, ev)
        check("admin", "POST /events", 403, "FORBIDDEN", s, b)
        rejected.append(ev["event_id"])
        s, b, _ = call(f"{SIEM}/events", token=token)
        check("admin", "GET /events", 200, None, s, b)
        s, b, _ = call(f"{SIEM}/alerts", token=token)
        check("admin", "GET /alerts", 200, None, s, b)

    # 6. Analista (como el Dashboard)
    analyst, token = register_analyst()
    ev = event("grupo_2_ids_ejemplo_propuesto.json", "analista")
    s, b, _ = call(f"{SIEM}/events", "POST", token, ev)
    check("analista", "POST /events", 403, "FORBIDDEN", s, b)
    rejected.append(ev["event_id"])
    s, b, _ = call(f"{SIEM}/events", token=token)
    check("analista", "GET /events", 200, None, s, b)
    s, b, _ = call(f"{SIEM}/alerts", token=token)
    check("analista", "GET /alerts", 200, None, s, b)

    # 7. Persistencia: lo aceptado está en el histórico y lo rechazado no
    stored = history_ids(token)
    for eid in accepted:
        ok = eid in stored
        rows.append(("analista", f"histórico contiene {eid}", "presente",
                     "presente" if ok else "ausente", ok))
        print(f"{'OK ' if ok else 'MAL'} aceptado {eid} {'está' if ok else 'NO está'} en el histórico")
    leaked = [eid for eid in rejected if eid in stored]
    ok = not leaked
    rows.append(("analista", f"histórico sin los {len(rejected)} eventos rechazados",
                 "ninguno", "ninguno" if ok else ", ".join(leaked), ok))
    print(f"{'OK ' if ok else 'MAL'} ningún evento rechazado aparece en el histórico"
          if ok else f"MAL eventos rechazados guardados: {leaked}")

    failures = sum(not r[4] for r in rows)
    print(f"\n{len(rows) - failures}/{len(rows)} comprobaciones correctas")
    if skipped:
        names = ", ".join(f"{a} ({n} casos)" for a, _, n in skipped)
        verdict = f"VALIDACIÓN INCOMPLETA: se han omitido los casos de {names}"
    elif failures:
        verdict = "VALIDACIÓN FALLIDA: hay comprobaciones que no coinciden con la matriz"
    else:
        verdict = "VALIDACIÓN COMPLETA: se han ejecutado todos los casos y todos son correctos"
    print(verdict)

    if args.md:
        now = datetime.datetime.now().strftime("%d/%m/%Y %H:%M")
        with open(args.md, "w") as f:
            f.write(f"Ejecución: {now} · SIEM {SIEM} · Identidad {IDENTITY}\n\n")
            f.write(f"**{verdict}.**\n\n")
            f.write("| Cuenta | Operación | Esperado | Obtenido | Resultado |\n")
            f.write("| --- | --- | --- | --- | --- |\n")
            for account, op, exp, got, ok in rows:
                f.write(f"| `{account}` | {op} | {exp} | {got} | {'✅' if ok else '❌'} |\n")
            f.write(f"\n{len(rows) - failures}/{len(rows)} comprobaciones correctas.\n")
        print(f"Tabla guardada en {args.md}")

    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
