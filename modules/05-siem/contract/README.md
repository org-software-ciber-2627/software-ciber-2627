# Contrato SIEM · Sprint 3

Especificación de la rama actual: ingesta persistente de HU8, histórico de HU10 y alertas reales. [openapi.json](openapi.json) es el contrato de referencia; [history-events.md](history-events.md) detalla navegación, errores y límites del histórico. Las operaciones del SIEM requieren autenticación mediante Identidad (G1) y autorización según los permisos definidos en roles-permissions.md, excepto GET /health.. La integración del Escáner se detalla en [scanner-events.md](scanner-events.md). La autenticación con Identidad (G1) se detalla en [identity-auth.md](identity-auth.md), ratificado con G1 el 20/11/2026.

El [inventario de contratos de integración](integration-contracts.md) identifica versiones revisadas, ejemplos, discrepancias y acuerdos pendientes de SEM-123/SEM-116. Distingue el contrato vigente de las propuestas de identidad, permisos, filtros y despliegue del Sprint 3.

## Interfaz

| Método | Ruta | Respuesta |
| --- | --- | --- |
| GET | `/health` | 200 con `status: ok` y `module: 05-siem` |
| POST | `/events` | 200 al guardar/reconocer reenvío; 400 inválido; 409 conflicto; 413 cuerpo demasiado grande; 415 tipo incorrecto; 500 error de esquema o integridad del almacén; 503 sin almacenamiento de eventos; 507 almacén de alertas lleno |
| GET | `/events` | 200 con `events`, `next_offset`, `next`; 400 consulta inválida; 503 indisponibilidad/timeout; 500 error inesperado |
| GET | `/alerts` | 200 con `{"alerts": [...]}` o `{"alerts":[]}`; 503/500 ante fallo de consulta |
| GET | `/alerts/{id}` | 200 con una alerta o 404 con `error.code: ALERT_NOT_FOUND`; 503/500 ante fallo de consulta |

Acceso local `http://localhost:8005`; red Docker `http://siem:80`.

## Evento común

Un objeto JSON por petición, con `event_id`, `timestamp`, `source`, `event_type`, `severity`, `title`, `description` y `details`. Los textos comunes no pueden ser vacíos; `event_id` admite de 1 a 128 caracteres ASCII del conjunto `[A-Za-z0-9._:-]`. `timestamp` termina en Z. `source` acepta `ids`, `honeypot`, `scanner` y `pentesting`; `severity` acepta `info`, `low`, `medium`, `high` o `critical`. `details` es un objeto que conserva campos específicos y valores nulos. Las claves superiores desconocidas se rechazan.

| Grupo | Ejemplo de datos específicos |
| --- | --- |
| G2 IDS | `rule_id`, `source_ip`, `target_ip`, `protocol`, `distinct_ports_count`, `window_seconds` |
| G3 Honeypot | `source_ip`, `service`, `username`, `credential`, `command` |
| G4 Escáner | `target`, `scan_id`, `tool`, `profile`, `script_id`, `evidence`, `cve`, `cvss` |
| G8 Pentesting | `tool`, `target`, `instances`, `solution` |

La validación común comprueba la cabecera común y que `details` sea un objeto. La implementación de persistencia añade las reglas descritas en [SEM-65](sem65-ingestion-proposal.md).

## Acuse y errores

Con el perfil `persistence`, POST confirma 200 después de almacenar o reconocer un reenvío idéntico. Misma clave `(source, event_id)` con otro contenido produce 409. Sin perfil o con almacenamiento inaccesible durante la petición responde 503. Con persistencia activa, PostgreSQL debe estar disponible al arrancar. Un error de esquema o integridad del almacén devuelve 500 `INTERNAL_ERROR` sin guardar el evento ni la alerta; reintentar no lo corrige. Evento y alerta se guardan en la misma transacción y no hay límite de alertas, así que esta implementación no produce 507. `507 STORAGE_FULL` se mantiene en OpenAPI 0.5.0 hasta que SOAR (G6) y Dashboard (G7) acuerden retirarlo. El acuse utiliza mensajes en inglés:

```json
{"status":"success","message":"Event stored successfully","event_id":"HP-981839239323"}
```

Los errores usan el siguiente formato:

```json
{"error":{"code":"VALIDATION_ERROR","message":"The event does not match the required schema"}}
```

Códigos de ingesta: `INVALID_JSON`, `VALIDATION_ERROR`, `UNSUPPORTED_MEDIA_TYPE`, `EVENT_ID_CONFLICT`, `PAYLOAD_TOO_LARGE`, `STORAGE_FULL` y `STORAGE_UNAVAILABLE`. El histórico usa `VALIDATION_ERROR`, `STORAGE_UNAVAILABLE` e `INTERNAL_ERROR` y devuelve `Cache-Control: no-store` en éxito y errores gestionados. Las alertas conservan `ALERT_NOT_FOUND`.

## Alertas

Cada alerta conserva todos los campos del evento y añade `alert_id`, `source_ip` y `target_ip`. IDS toma las IP de `details`; Honeypot tiene destino null; Escáner tiene origen null y destino `details.target.ip`. Pentesting conserva su URL en `details.target` y deja las dos IP a null. El modelo de alerta no incluye `status`, `priority`, `risk_score`, `recommended_action` ni `related_events`.

`GET /alerts` lista las alertas generadas y `GET /alerts/{id}` consulta el mismo almacén mediante un identificador exacto. Las alertas se guardan en PostgreSQL y se conservan al reiniciar con el mismo `alert_id`; sin el perfil `persistence` ambas consultas responden 503. Un evento informativo se conserva únicamente en el histórico.

## Integración del Escáner

[scanner-events.md](scanner-events.md) especifica la recepción persistente del Escáner y el valor `info` en el catálogo común de eventos. Las bases existentes necesitan la migración 003. El catálogo público de alertas mantiene `low`, `medium`, `high` y `critical`; un evento informativo no genera una alerta automáticamente.

Los ejemplos son datos simulados de laboratorio. El comportamiento de ingesta se detalla en [SEM-65](sem65-ingestion-proposal.md). La [matriz de pruebas del histórico](../docs/history-events-tests.md) identifica ejecución y límites. Las versiones históricas del contrato permanecen en Git.

## Filtros del histórico — HU11

`GET /events` admite los parámetros opcionales `source`, `severity`, `from` y `to`, combinables mediante AND, además de `limit` y `offset`.

Ejemplo:

`GET /events?source=ids&severity=high&limit=10&offset=0`

El enlace `next` conserva los filtros activos. Las consultas sin filtros mantienen el comportamiento anterior.

Los parámetros inválidos producen HTTP 400 con código `VALIDATION_ERROR`. Una consulta sin coincidencias devuelve HTTP 200 con una colección vacía.

La semántica de los filtros y sus ejemplos se detallan en [history-events.md](history-events.md).
