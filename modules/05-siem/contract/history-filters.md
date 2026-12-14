# Filtros del histórico de eventos · HU11 / SEM-28

`GET /events` admite filtros opcionales sin cambiar el formato del evento, su orden ni la paginación. La ruta requiere el token Bearer de Identidad y aplica la [matriz de permisos](roles-permissions.md). El contrato HTTP se publica en [OpenAPI](openapi.json).

| Parámetro | Valores |
| --- | --- |
| `source` | Un valor de `ids`, `honeypot`, `scanner` o `pentesting` |
| `severity` | Un valor de `info`, `low`, `medium`, `high` o `critical` |
| `from` | Límite temporal inferior inclusivo |
| `to` | Límite temporal superior exclusivo |

Los filtros se combinan con AND y cada extremo temporal puede enviarse por separado. Sin filtros, se conserva el comportamiento del [histórico](history-events.md). Se mantienen `limit` de 1 a 500 (100 por defecto) y `offset` no negativo (0 por defecto), con `offset + limit` dentro del rango de un entero de 64 bits.

Las fechas usan RFC 3339 en UTC con sufijo `Z`, segundos y hasta nueve cifras fraccionarias. No hay un límite adicional para la duración del intervalo. Si se envían ambos extremos, `from` debe ser anterior a `to`.

La comparación se hace sobre `occurred_at`, el instante de detección almacenado con precisión de microsegundos. Los límites de mayor precisión se ajustan al microsegundo superior para conservar las comparaciones `>= from` y `< to` sobre los instantes almacenados. El JSON devuelve `timestamp` con el texto original cuando está disponible.

```http
GET /events?limit=100&offset=0&source=scanner&severity=info&from=2026-12-01T10:00:00Z&to=2026-12-01T11:00:00Z
Authorization: Bearer TOKEN_DE_EJEMPLO
Accept: application/json
```

Sigue `next` como enlace relativo al origen. Si el cliente construye la petición con `next_offset`, debe conservar `limit` y los mismos filtros. Sin coincidencias, la API responde `200` con `events: []`, `next: null` y `next_offset: null`. Un valor vacío, inválido, repetido, desconocido o un intervalo invertido o vacío por igualdad de extremos devuelve `400 VALIDATION_ERROR`.
