# SEM-136 · Fallos de Identidad y regresión de la autenticación del SIEM

Parte de HU18 (SEM-34). Comprueba que el SIEM **deniega el acceso con 503 `IDENTITY_UNAVAILABLE`** cuando el Módulo 1 (Identidad) falla, que **se recupera solo** cuando Identidad vuelve, y que la autenticación y la autorización completas siguen funcionando con los servicios reales. El comportamiento exigido está en el [contrato de autenticación](../contract/identity-auth.md), sección «Indisponibilidad de Identidad» y «Criterios verificables de integración». Las pruebas de tokens corresponden a SEM-134 y el recorrido con productores y consumidores reales a SEM-135 ([sem135-recorrido-autenticado.md](sem135-recorrido-autenticado.md)).

## Entorno (01/12/2026)

| Componente | Revisión |
| --- | --- |
| Rama probada | `equipo-05-siem/SEM-136-fallos-identidad` en `27077cc`: `integracion/sprint-3` (`2708bef`) más el commit de tests de esta subtarea. El código de producción del SIEM es el de la integración, sin cambios |
| Compose | `docker-compose.yml` de `integracion/sprint-3`, en una copia de trabajo separada y un proyecto propio (`sem136-ensayo`), con volúmenes nuevos |
| Credenciales | De laboratorio, en un `.env` local ignorado por Git. Ni las contraseñas ni los tokens aparecen en esta evidencia |
| Máquina | macOS con Docker Desktop, Java 21 |

## 1. Tests unitarios del validador real (`G1IdentityValidatorTests`)

Los tests HTTP del SIEM sustituyen a G1 por un validador de prueba. Estos tests prueban la clase que se ejecuta en producción, `G1IdentityValidator`, contra un servidor HTTP local que hace de G1. Sin Spring ni Docker. **24 casos, 0 fallos.**

| G1 responde | Resultado del SIEM | `Retry-After` |
| --- | --- | --- |
| 200 con `valid: true` | Identidad aceptada; llama a `/auth/validate` con `Authorization: Bearer` | — |
| 200, con `IDENTITY_URL` acabada en `/` | Sigue llamando a `/auth/validate` | — |
| 401 | 401 `UNAUTHENTICATED` | — |
| 500, 502, 503 | 503 `IDENTITY_UNAVAILABLE` | Sí |
| Tarda más que el *timeout* de lectura | 503, sin esperar a G1 | Sí |
| Conexión rechazada | 503 | Sí |
| 200 incompatible (8 variantes: `valid` falso o ausente, sin usuario, sin rol, usuario en blanco, `null`, texto que no es JSON, cuerpo vacío) | 503 | No |
| 204, 302, 400, 403, 404 (no sigue la redirección) | 503 | No |
| `IDENTITY_URL` vacía o en blanco | 503, sin llamar a nadie | No |
| `IDENTITY_URL` que no es http(s) | Error de configuración al arrancar | — |

En todos los casos de error se comprueba que **el token no aparece** en el mensaje de la excepción ni en sus causas.

## 2. Regresión del SIEM (`scripts/test-storage.py`)

Ejecutado en la rama probada con Docker. Levanta un PostgreSQL desechable y falla si queda algún test omitido.

| Comprobación | Resultado |
| --- | --- |
| Suites Java con PostgreSQL (`./mvnw clean verify`) | **184 tests, 0 fallos, 0 errores, 0 omitidos** (160 anteriores + 24 nuevos) ✅ |
| Migraciones de base de datos (6 comprobaciones) | PASS ✅ |
| Aplicación empaquetada: valida tokens con Identidad y no guarda nada sin token | PASS ✅ |
| Aplicación empaquetada: aplica la matriz de roles y no guarda lo que deniega | PASS ✅ |
| Caída real de PostgreSQL: 503 `STORAGE_UNAVAILABLE`, recuperación sin pérdida de datos | PASS ✅ |
| *Smoke checks* HTTP | 42 PASS ✅ |
| Identidad caída: 503 mientras `/health` sigue disponible | PASS ✅ |
| El log de la aplicación no contiene el token | PASS ✅ |

## 3. Caída real de Identidad en el Compose

Con todos los servicios sanos, un analista registrado en Identidad consulta `GET /alerts` del SIEM (`http://localhost:8005`) mientras se para, se congela y se recupera el contenedor `identidad`. Las causas son las que registra el SIEM en su log (`Authentication unavailable for GET /alerts: …`).

| Caso | Acción | Esperado | Obtenido |
| --- | --- | --- | --- |
| Base | — | 200 | 200 ✅ |
| Identidad parada | `docker compose stop identidad` | 503 `IDENTITY_UNAVAILABLE` con `Retry-After: 30` | 503, `Retry-After: 30`, en 1,01 s. Causa: `HttpConnectTimeoutException` (salta el *timeout* de conexión de 1 s) ✅ |
| SIEM con Identidad parada | `GET /health` | 200 | 200 ✅ |
| Identidad congelada | `docker compose pause identidad` | 503 sin quedarse colgado | 503, `Retry-After: 30`, en 0,003 s. Causa: `ConnectException` ✅ |
| Identidad recuperada | `unpause` / `up -d --wait identidad` | 200 con el mismo token, sin reiniciar el SIEM | 200 en las dos recuperaciones ✅ |
| Tokens en el log del SIEM | `docker compose logs siem \| grep -c "$TOKEN"` | 0 | 0 ✅ |
| Resto de servicios | `docker compose ps` | Ninguno se cae por perder Identidad | Todos siguen en marcha. `identidad` aparece `unhealthy` justo después del `unpause` y vuelve a `healthy` sola ✅ |

**Limitación.** En Docker Desktop, un contenedor congelado rechaza la conexión en vez de dejarla abierta, así que no se puede provocar en el Compose el *timeout* de lectura de 2 s (G1 acepta la conexión pero no contesta). Ese caso lo cubre `slowG1TimesOutAsUnavailableAndRetryable` en la sección 1.

## 4. Regresión con los servicios reales

Ejecutada en el mismo entorno, después de las caídas.

### Matriz de identidades (`scripts/test-identities.py`): 35/35, «VALIDACIÓN COMPLETA»

| Cuenta | `POST /events` (su `source`) | `POST /events` (otro `source`) | `GET /events` | `GET /alerts` |
| --- | --- | --- | --- | --- |
| Sin token | 401 | — | 401 | 401 |
| `svc-ids` | 200 | 403 `SOURCE_MISMATCH` | 403 | 403 |
| `svc-honeypot` | 200 | 403 `SOURCE_MISMATCH` | 403 | 403 |
| `svc-escaner` | 200 | 403 `SOURCE_MISMATCH` | 403 | 403 |
| `svc-pentesting` | 200 | 403 `SOURCE_MISMATCH` | 403 | 403 |
| `svc-soar` | 403 | — | 403 | 200 |
| `servicio` (transitoria) | 403 | — | — | 403 |
| `admin` | 403 | — | 200 | 200 |
| analista | 403 | — | 200 | 200 |

Todos los resultados coinciden con lo esperado. Los 4 eventos aceptados aparecen en el histórico y ninguno de los 8 rechazados.

### Tokens (`scripts/test-auth.py`): 9/9

| Caso | Esperado | Obtenido |
| --- | --- | --- |
| Token válido | 200 | 200 ✅ |
| Sin token | 401 | 401 ✅ |
| Cadena cualquiera | 401 | 401 ✅ |
| Firma alterada | 401 | 401 ✅ |
| Firmado con otra clave | 401 | 401 ✅ |
| Control: firmado en la prueba, vigente | 200 | 200 ✅ |
| Expirado | 401 | 401 ✅ |
| Revocado con `POST /auth/logout` | 401 | 401 ✅ |
| Tokens en los logs de `siem` e `identidad` | Ninguno | Ninguno ✅ |

El resultado es el mismo que en el ensayo de SEM-135: los cambios de la integración no han roto la autenticación ni la autorización.

## 5. Criterios del contrato cubiertos

| Criterio verificable (`identity-auth.md`) | Evidencia |
| --- | --- |
| Identidad caída, lenta o devolviendo 5xx → 503 `IDENTITY_UNAVAILABLE` y acceso denegado | Secciones 1 y 3 |
| Identidad recuperada → las peticiones con token válido vuelven a ser aceptadas | Sección 3 |
| `POST /events` rechazado por autenticación → ninguna fila insertada | Sección 2 y sección 4 (histórico sin los rechazados) |
| Logs del SIEM sin tokens ni contraseñas | Secciones 1, 2, 3 y 4 |
| Regresión de tokens y de la matriz de permisos con servicios reales | Sección 4 |

## 6. Cómo reproducirlo

1. Tests unitarios: `cd modules/05-siem && ./mvnw -q test -Dtest=G1IdentityValidatorTests`.
2. Regresión del SIEM: `python3 modules/05-siem/scripts/test-storage.py` con Docker en marcha.
3. Caída real: como en la guía de [SEM-135](sem135-recorrido-autenticado.md), en una copia de trabajo separada (`git worktree add --detach ../sem136-ensayo <commit>`) con su propio `.env` (incluida `PENTEST_DB_PASSWORD`) y `export COMPOSE_PROJECT_NAME=sem136-ensayo`. Después, `docker compose up --build -d --wait`, registrar un analista en `POST http://127.0.0.1:8001/auth/register` y consultar `GET http://localhost:8005/alerts` con su token antes y después de `docker compose stop|pause|unpause identidad`.
4. Regresión con servicios reales: en ese entorno, `test-identities.py` y `test-auth.py`, como en la SEM-135.
5. Al terminar, desde la copia de ensayo: `docker compose down -v` (borra solo los contenedores y volúmenes de `sem136-ensayo`) y `unset COMPOSE_PROJECT_NAME`.
6. Volver al repositorio habitual (`cd ~/software-ciber-2627`) y limpiar la copia desechable antes de retirarla. `git worktree remove` falla si la copia conserva el `.env` u otros archivos sin versionar o generados (`target/`, informes). Primero, `git -C ../sem136-ensayo clean -ndx` para ver qué se va a borrar; solo deben aparecer archivos de `../sem136-ensayo`. Después, `git -C ../sem136-ensayo clean -fdx` para borrarlos y `git worktree remove ../sem136-ensayo` para retirar la copia. La limpieza solo afecta a la copia de ensayo; el `.env` del repositorio habitual no se toca.
