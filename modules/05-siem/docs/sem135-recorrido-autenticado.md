# Recorrido autenticado de productores y consumidores · SEM-135

Parte de [SEM-34](https://moncholi.atlassian.net/browse/SEM-34) (HU18). Comprueba con los servicios reales del Compose que cada productor y consumidor del SIEM se autentica contra el Módulo 1 con su propia cuenta y que el SIEM aplica la [matriz de permisos](../contract/roles-permissions.md). El acuerdo con G1 está en el [contrato de autenticación](../contract/identity-auth.md). Las pruebas con *stub* de Identidad corresponden a SEM-134 y los fallos de Identidad, a SEM-136.

Esta evidencia completa la de [SEM-127](https://moncholi.atlassian.net/browse/SEM-127?focusedCommentId=10152), hecha sobre el mismo commit, que verificó con servicios reales que los productores publican y que SOAR y Dashboard consumen. Aquí se cubren los casos de identidad y permisos que SEM-127 no ejecutó: los accesos que deben denegarse y el ciclo de vida de los tokens.

## Entorno del ensayo (30/11/2026)

| Componente | Revisión |
| --- | --- |
| Commit probado | `integracion/sprint-3` en [`b8959eff77d25fe62f35edb0ca70669c0de1ae42`](https://github.com/org-software-ciber-2627/software-ciber-2627/commit/b8959eff77d25fe62f35edb0ca70669c0de1ae42), el mismo de SEM-127. Contiene la candidata de G5 `f92059a` (SEM-133, SEM-134 y SEM-142) |
| Compose | `docker-compose.yml` de ese commit, sin ajustes locales. Arrancaron los 11 servicios en estado sano |
| Credenciales | De laboratorio, generadas en un `.env` local ignorado por Git. Ni las contraseñas ni los tokens aparecen en esta evidencia |
| Volúmenes | Vacíos al empezar (`docker compose down -v`) |
| Scripts | `test-identities.py` de esta PR y `test-auth.py` de SEM-134 |

## 1. Matriz de identidades y permisos

Ejecutado con `scripts/test-identities.py`, que hace un único login con cada cuenta en Identidad y prueba cada operación protegida del SIEM.

Ejecución: 30/11/2026 15:56 · SIEM http://localhost:8005 · Identidad http://localhost:8001

| Cuenta | Operación | Esperado | Obtenido | Resultado |
| --- | --- | --- | --- | --- |
| `(sin token)` | POST /events | 401 UNAUTHENTICATED | 401 UNAUTHENTICATED | ✅ |
| `(sin token)` | GET /events | 401 UNAUTHENTICATED | 401 UNAUTHENTICATED | ✅ |
| `(sin token)` | GET /alerts | 401 UNAUTHENTICATED | 401 UNAUTHENTICATED | ✅ |
| `svc-ids` | POST /events (source=ids) | 200 | 200 | ✅ |
| `svc-ids` | POST /events (source=honeypot) | 403 SOURCE_MISMATCH | 403 SOURCE_MISMATCH | ✅ |
| `svc-ids` | GET /events | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `svc-ids` | GET /alerts | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `svc-honeypot` | POST /events (source=honeypot) | 200 | 200 | ✅ |
| `svc-honeypot` | POST /events (source=ids) | 403 SOURCE_MISMATCH | 403 SOURCE_MISMATCH | ✅ |
| `svc-honeypot` | GET /events | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `svc-honeypot` | GET /alerts | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `svc-escaner` | POST /events (source=scanner) | 200 | 200 | ✅ |
| `svc-escaner` | POST /events (source=ids) | 403 SOURCE_MISMATCH | 403 SOURCE_MISMATCH | ✅ |
| `svc-escaner` | GET /events | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `svc-escaner` | GET /alerts | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `svc-pentesting` | POST /events (source=pentesting) | 200 | 200 | ✅ |
| `svc-pentesting` | POST /events (source=ids) | 403 SOURCE_MISMATCH | 403 SOURCE_MISMATCH | ✅ |
| `svc-pentesting` | GET /events | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `svc-pentesting` | GET /alerts | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `svc-soar` | POST /events | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `svc-soar` | GET /events | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `svc-soar` | GET /alerts | 200 | 200 | ✅ |
| `servicio (transitoria)` | POST /events | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `servicio (transitoria)` | GET /alerts | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `admin` | POST /events | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `admin` | GET /events | 200 | 200 | ✅ |
| `admin` | GET /alerts | 200 | 200 | ✅ |
| `analista` | POST /events | 403 FORBIDDEN | 403 FORBIDDEN | ✅ |
| `analista` | GET /events | 200 | 200 | ✅ |
| `analista` | GET /alerts | 200 | 200 | ✅ |
| `analista` | histórico contiene SEM-135-ids-81652549ccee | presente | presente | ✅ |
| `analista` | histórico contiene SEM-135-honeypot-de4475d5b842 | presente | presente | ✅ |
| `analista` | histórico contiene SEM-135-scanner-9b75716c53ba | presente | presente | ✅ |
| `analista` | histórico contiene SEM-135-pentesting-c51d2ed546e5 | presente | presente | ✅ |
| `analista` | histórico sin los 8 eventos rechazados | ninguno | ninguno | ✅ |

35/35 comprobaciones correctas. No se omitió ningún caso: las nueve cuentas (seis `svc-*`, `servicio`, `admin` y el analista) iniciaron sesión y ejecutaron todos sus casos.
## 2. Tokens válidos, inválidos, expirados y revocados

Ejecutado con `scripts/test-auth.py` contra Identidad y SIEM reales.

| Caso | Esperado | Obtenido |
| --- | --- | --- |
| Token válido | 200 | 200 ✅ |
| Sin token | 401 | 401 ✅ |
| Cadena que no es un JWT | 401 | 401 ✅ |
| Firma alterada | 401 | 401 ✅ |
| Firmado con otra clave | 401 | 401 ✅ |
| Control: firmado con la clave de Identidad, vigente | 200 | 200 ✅ |
| Expirado | 401 | 401 ✅ |
| Revocado con `POST /auth/logout` | 401 | 401 ✅ |
| Tokens en los logs de `siem` e `identidad` | Ninguno | Ninguno ✅ |

## 3. Recorrido con los servicios reales

| Módulo | Cuenta | Evidencia |
| --- | --- | --- |
| G2 IDS | `svc-ids` | SEM-127: P004 publicado con acuse 200, en el histórico y con alerta |
| G3 Honeypot | `svc-honeypot` | SEM-127: `peticiones_rechazadas` aceptado con 200 y recuperado en el histórico |
| G4 Escáner | `svc-escaner` | SEM-127: 200 y acuse; los dos eventos en el histórico |
| G8 Pentesting | `svc-pentesting` | SEM-127: hallazgo enviado y recuperado una sola vez |
| G6 SOAR | `svc-soar` | SEM-127: consulta las alertas en el sondeo y crea el incidente del P004. En este ensayo, 0 respuestas 401 en los logs de `soar` y `escaner` |
| G7 Dashboard | analista | SEM-127: el proxy devuelve 200 en login, histórico, detalle de alerta e incidentes. La comprobación por navegador se sigue en SEM-154 |

## 4. Bloqueos

En un ensayo previo sobre la candidata `f92059a` aparecieron cuatro bloqueos. Ninguno se reproduce en `b8959ef`:

| ID | Bloqueo en la candidata | Estado en `b8959ef` |
| --- | --- | --- |
| B1 | El SOAR recibía 401: leía un `SIEM_TOKEN` fijo | ✅ Resuelto. El SOAR hace login con `svc-soar` y el Compose le pasa sus credenciales (SEM-127; 0 respuestas 401 en este ensayo) |
| B2 | El Escáner publicaba sin `Authorization` | ✅ Resuelto. El Escáner obtiene el token de `svc-escaner` (`modules/04-escaner/src/auth.py`; SEM-127) |
| B3 | El Compose común asignaba al IDS la cuenta `servicio` | ✅ Resuelto. El Compose usa `svc-ids` por defecto, sin ajustes locales |
| B4 | La autenticación del SIEM no estaba en la rama común | ✅ Resuelto para el Integration Day: `integracion/sprint-3` contiene SEM-133, SEM-134 y SEM-142 |

**Pendiente, fuera del alcance de esta tarea:** el SIEM todavía usa `SIEM_DB_PASSWORD` del entorno y no lee `siem_db_password` de Identidad con `svc-siem`.

## Cómo repetirlo

El ensayo se ejecuta en una copia de trabajo separada y en un proyecto Compose propio, `sem135-ensayo`. La copia separada tiene su propio `.env`, así que `cp .env.example .env` no pisa la configuración habitual. El proyecto propio tiene sus propios contenedores, redes y volúmenes, así que `docker compose down -v` solo borra los volúmenes del ensayo. Los puertos publicados son los mismos que los del entorno habitual, así que antes hay que parar cualquier otro Cyberurjc que esté en marcha (`docker compose down`, sin `-v`, para conservar sus datos).

1. Desde el repositorio habitual, crear la copia de trabajo separada en el commit probado y entrar en ella: `git worktree add --detach ../sem135-ensayo b8959ef` y `cd ../sem135-ensayo`.
2. Dentro de esa copia, `cp .env.example .env` y rellenar con valores de laboratorio todas las contraseñas, incluidas `ADMIN_PASSWORD`, `SERVICE_PASSWORD` y las `SERVICE_PASSWORD_*`. `SECRET_SIEM_DB_PASSWORD` debe coincidir con `SIEM_DB_PASSWORD`.
3. `export COMPOSE_PROJECT_NAME=sem135-ensayo`. Desde ese momento, todos los `docker compose` de esa terminal usan el proyecto de prueba, incluido el que lanza `test-auth.py` para revisar los logs. Se puede comprobar con `docker compose ls`.
4. `docker compose up --build -d` y esperar a que todos los servicios estén sanos (`docker compose ps`).
5. `python3 modules/05-siem/scripts/test-identities.py --md /tmp/matriz.md`. Si la copia todavía no incluye el script de esta PR, ejecutarlo indicando su ruta en la copia habitual. Debe terminar con «VALIDACIÓN COMPLETA». Si alguna cuenta no puede iniciar sesión, sus casos aparecen como `OMITIDO`, cuentan como fallo y el resultado es «VALIDACIÓN INCOMPLETA».
6. `JWT_SECRET_KEY=… SIEM_URL=http://localhost:8005 python3 modules/05-siem/scripts/test-auth.py` (sin cargar `.env` completo: su `SIEM_URL` apunta a la red interna de Docker).
7. `docker compose logs soar escaner --since 10m | grep -c " 401"` debe devolver 0.
8. Al terminar, `docker compose down -v` (borra solo los volúmenes de `sem135-ensayo`) y `unset COMPOSE_PROJECT_NAME`. Después, volver al repositorio habitual y eliminar la copia con `git worktree remove ../sem135-ensayo`. Su `.env` está ignorado por Git, así que se borra con ella.
