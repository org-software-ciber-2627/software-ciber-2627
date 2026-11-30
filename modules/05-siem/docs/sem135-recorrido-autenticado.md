# Recorrido autenticado de productores y consumidores · SEM-135

Parte de [SEM-34](https://moncholi.atlassian.net/browse/SEM-34) (HU18). Comprueba con los servicios reales del Compose que cada productor y consumidor del SIEM se autentica contra el Módulo 1 con su propia cuenta y que el SIEM aplica la [matriz de permisos](../contract/roles-permissions.md). El acuerdo con G1 está en el [contrato de autenticación](../contract/identity-auth.md). Las pruebas con *stub* de Identidad corresponden a SEM-134 y los fallos de Identidad, a SEM-136.

## Entorno del ensayo (30/11/2026)

| Componente | Revisión |
| --- | --- |
| Rama probada | `equipo-05-siem/SEM-118-candidata-sprint3` en `f92059a`, que incluye SEM-133, SEM-134 y SEM-142 |
| Compose | `docker-compose.yml` de la candidata, con un ajuste local para que el IDS use `svc-ids` (equivalente a la PR #132) |
| Credenciales | De laboratorio, generadas en un `.env` local ignorado por Git. Ni las contraseñas ni los tokens aparecen en esta evidencia |
| Volumen PostgreSQL | Vacío al empezar (`docker compose down -v`) |

## 1. Matriz de identidades

Ejecutado con `scripts/test-identities.py`, que hace un único login con cada cuenta en Identidad y prueba cada operación protegida del SIEM.

Ejecución: 30/11/2026 13:25 · SIEM http://localhost:8005 · Identidad http://localhost:8001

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
| `analista` | histórico contiene SEM-135-ids-c6b2925414dc | presente | presente | ✅ |
| `analista` | histórico contiene SEM-135-honeypot-57592aa50701 | presente | presente | ✅ |
| `analista` | histórico contiene SEM-135-scanner-da82eb3dba0e | presente | presente | ✅ |
| `analista` | histórico contiene SEM-135-pentesting-afbb24d04722 | presente | presente | ✅ |
| `analista` | histórico sin los 8 eventos rechazados | ninguno | ninguno | ✅ |

35/35 comprobaciones correctas.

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

| Módulo | Cuenta | Acción | Resultado |
| --- | --- | --- | --- |
| G3 Honeypot | `svc-honeypot` | 6 logins FTP fallidos contra `127.0.0.1:2121` | El honeypot obtuvo su token de Identidad para `svc-honeypot` y envió 12 eventos (`HP-1` a `HP-12`) con HTTP 200, entre ellos `HP-12` (`fuerza_bruta`). Todos aparecen en `GET /events` consultado como analista ✅ |
| G2 IDS | `svc-ids` | 6 logins fallidos en Identidad desde `203.0.113.50` (`X-Forwarded-For`) | Identidad respondió 401 ×4 y 429 ×2 y envió su auditoría al IDS. El IDS detectó P004 y publicó `IDS-P004-203.0.113.50-20261130T123006Z`| G2 IDS | `svc-ids` | 6 logn | G2 IDS | `svc-ids` | 6 logins fallidos recibe 403, la aceptación del evento confirma que el IDS usó `svc-ids` ✅ |
| G7 Dashboard | analista | Login en `http://localhost:8007` y consulta de eventos y alertas | El analista inicia sesión a través del proxy del Dashboard (`/api/identidad/auth/login` → 200) y ve en «Últimas alertas» las alertas generadas por los eventos del IDS (P004), el honeypot, el escáner y pentesting. `/api/siem/events` y `/| G7 Dashboard | analista | Login en `http://localhost:8007` y consulta de eventos y alertas | El analista inicia sesión a través del proxy del Dashboard (`/api/identidad/auth/login` → 200) y ve en «Últimas alertas» las alertas generadas por los eventos del IDS (P004), el honeypot, el eciona (ver matriz) |
| G6 SOAR | `svc-soar` (prevista) | Sondeo automático de `GET /alerts` | ❌ 401 en cada sondeo: lee un token fijo de `SIEM_TOKEN`, que el Compose no define, y no hace login con `svc-soar`. La cuenta sí funciona (ver matriz) |
| G4 Escáner | `svc-escaner` (prevista) | Revisión de código (sin escaneo en curso) | ❌ `jobs.py` envía `POST /events` sin `Authorization` y el Compose no le pasa variables de Identidad: sus envíos recibirán 401. La cuenta sí funciona (ver matriz) |
| G8 Pentesting | `svc-pentesting` | Publicación al SIEM opcional, no conectada | No aplica. La cuenta funciona (ver matriz) |

## 4. Bloqueos registrados

| ID | Bloqueo | Equipo | Responsable | Siguiente paso |
| --- | --- | --- | --- | --- |
| B1 | El SOAR recibe 401 al leer alertas | G6 | Embajador de G6 | Login con `svc-soar`, renovar el token antes de los 30 min y no tratar 401/503 como «no hay alertas»; añadir sus credenciales al Compose común |
| B2 | El Escáner publica sin autenticación | G4 | Embajador de G4 | Login con `svc-escaner`, enviar `Authorization: Bearer` y tratar 401/503 según `identity-auth.md`; añadir `IDENTIDAD_URL` y su contraseña al Compose común |
| B3 | El Compose común asigna al IDS la cuenta `servicio`, que no tiene permisos en el SIEM | G7 / G2 | Responsable de release | Fusionar la PR #132 (`svc-ids`) |
| B4 | La autenticación del SIEM (SEM-133, SEM-134, SEM-142) no está en `main` | G5 | Embajador de G5 | Fusionar la rama candidata antes del Integration Day (01/12| B4 | La autenticación del SIEM (SEM-133, SEM-134, SEM-142) no está en `main` | G5 | Embajador de G5 | Fusionar la rama istrarlos en el ROAM.

Los bloqueos B1 a B3 se escalan al Scrum de Scrums por el embajador de G5 (nivel 2 del protocolo de escalado) para registrarlos en el ROAM.

**Pendiente, fuera del alcance de esta tarea:** el SIEM todavía usa `SIEM_DB_PASSWORD` del entorno y no lee `siem_db_password` de Identidad con `svc-siem`.

## Cómo repetirlo

1. `cp .env.example .env` y rellenar con valores de laboratorio todas las contraseñas, incluidas las `SERVICE_PASSWORD_*`. `SECRET_SIEM_DB_PASSWORD` debe coincidir con `SIEM_DB_PASSWORD`.
2. Mientras no se fusione la PR #132, crear un `docker-compose.override.yml` local con `IDS_SERVICE_USERNAME: svc-ids` e `IDS_SERVICE_PASSWORD: ${SERVICE_PASSWORD_IDS}`.
3. `docker compose down -v && docker compose up --build -d` y esperar a que todos los servicios estén sanos.
4. `python3 modules/05-siem/scripts/test-identities.py --md /tmp/matriz.md`
5. `JWT_SECRET_KEY=… SIEM_URL=http://localhost:8005 python3 modules/05-siem/scripts/test-auth.py` (sin cargar `.env` completo: su `SIEM_URL` apunta a la red interna de Docker).
6. Generar actividad real en el honeypot (FTP en `127.0.0.1:2121`) y logins fallidos en Identidad con `X-Forwarded-For`, y consultar `GET /events` como analista.
