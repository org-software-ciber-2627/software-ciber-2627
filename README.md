# Ciberurjc

Monorepo compartido de la asignatura Ingeniería del Software (3º Grado en Ciberseguridad, URJC). 8 equipos construyen una única herramienta integrada, tipo "mini-SOC": cada equipo es dueño de un módulo, y todos comparten la misma infraestructura de despliegue (`docker-compose.yml`) y el mismo pipeline de CI.

## Módulos

| # | Carpeta | Módulo | Equipo | Puerto |
|---|---|---|---|---|
| 1 | `modules/01-identidad` | Identidad y secretos | `equipo-01-identidad` | 8001 |
| 2 | `modules/02-ids` | IDS/NIDS | `equipo-02-ids` | 8002 |
| 3 | `modules/03-honeypot` | Honeypot | `equipo-03-honeypot` | 8003 |
| 4 | `modules/04-escaner` | Escáner de vulnerabilidades | `equipo-04-escaner` | 8004 |
| 5 | `modules/05-siem` | SIEM | `equipo-05-siem` | 8005 |
| 6 | `modules/06-soar` | SOAR | `equipo-06-soar` | 8006 |
| 7 | `modules/07-dashboard` | Panel de control (Dashboard) | `equipo-07-dashboard` | 8007 |
| 8 | `modules/08-pentesting` | Pentesting externo | `equipo-08-pentesting` | 8008 |

## Cómo arrancarlo

```bash
cp .env.example .env
```

Antes de arrancar, edita `.env` y rellena `SIEM_DB_PASSWORD` y `PENTEST_DB_PASSWORD` para que Compose pueda iniciar las bases de datos; `JWT_SECRET_KEY` y `ADMIN_PASSWORD` para iniciar sesión en el Dashboard; y las variables `SERVICE_PASSWORD_*` que requiere la integración. `SECRET_SIEM_DB_PASSWORD` debe coincidir con `SIEM_DB_PASSWORD`. Usa valores locales de prueba y no compartas ni subas `.env`.

```bash
docker compose up --build -d
docker compose ps
```
Espera a que los ocho módulos aparezcan como healthy antes de continuar con el escenario.


Cada módulo responde en `http://localhost:80NN/health` con `{"status":"ok","module":"NN-nombre"}`.


## Escenario de demostración de extremo a extremo (§3.7)

Este recorrido debe ejecutarse en directo, sin mocks y con la plataforma desplegada:

1. Iniciar sesión una sola vez en el Dashboard con una cuenta del Módulo 1 (Identidad).
2. El equipo de Pentesting lanza una campaña de fuerza bruta y escaneo siguiendo el procedimiento CampañaE2E del [README de Pentesting](modules/08-pentesting/README.md).
3. Comprobar la detección del [Honeypot](modules/03-honeypot/README.md) y el [IDS](modules/02-ids/README.md), y los hallazgos del último escaneo del [Escáner](modules/04-escaner/README.md).
4. Comprobar que el [SIEM](modules/05-siem/README.md) genera una alerta priorizada.
5. Comprobar en el [SOAR](modules/06-soar/README.md) el incidente, el playbook de bloqueo simulado y las métricas MTTD y MTTR.
6. Confirmar en el [Dashboard](modules/07-dashboard/README.md) que se muestran la alerta, el incidente, los hallazgos, la actividad del Honeypot y la salud de los ocho módulos.


## Plan de release y checklist de despliegue (DASHG7-161)

| Fecha | Hito y comprobación | Responsable |
|---|---|---|
| 26/11/2026 | Contratos congelados; confirmar contratos de los ocho módulos. | Embajador de cada equipo |
| 05/12/2026 | Feature freeze; no añadir funcionalidades nuevas. | Embajador de cada equipo |
| 11/12/2026 | Code freeze; aceptar solo correcciones de defectos y comprobar que el CI está en verde. | Responsable de release: embajador del Dashboard |
| 13/12/2026 | Desplegar la release candidate; verificar los ocho healthchecks y ejecutar el escenario §3.7. | Embajador del Dashboard, con apoyo de los equipos responsables |
| 15/12/2026 | Sprint Review; presentar la release candidate y los resultados de las pruebas. | Embajador del Dashboard y embajadores de los equipos |

La rama `release/sprint-3` se creará desde el SHA candidato aceptado. No se incorporarán cambios directamente: las correcciones deberán revisarse y superar el CI antes de entrar en la release.


## Flujo de trabajo

1. Cada equipo trabaja en su propia rama (`equipo-NN-nombre`).
2. Los cambios llegan a `main` solo mediante **Pull Request**.
3. El CI (`build-and-health` y `event-schema`) debe estar en verde.
4. Solo aprueban los representantes de equipo (grupo `@org-software-ciber-2627/reps`, ver `.github/CODEOWNERS`). Un representante no puede aprobar su propio PR, así que pedid la revisión al representante de otro equipo.
5. Con al menos una aprobación de un representante y CI verde, se fusiona a `main`.

El equipo de Dashboard (`equipo-07-dashboard`) mantiene el CI y la infraestructura compartida (este `docker-compose.yml` y `.github/`), pero **no aprueba ni bloquea el trabajo de los demás equipos**.

## Cómo sustituir vuestro placeholder por el servicio real

Cada módulo arranca hoy como un contenedor `nginx:alpine` mínimo que solo responde en `/health`. Para sustituirlo:

1. Reemplazad el `Dockerfile` de vuestra carpeta (`modules/NN-nombre/Dockerfile`) por el de vuestra aplicación real.
2. Mantened el mismo puerto interno (80) y el endpoint `GET /health` respondiendo `200` — el CI y el docker-compose dependen de ello.
3. Publicad el contrato de vuestra API en `modules/NN-nombre/contract/` antes de programar la lógica interna.
4. Construid mocks de las dependencias que todavía no existan, en `modules/NN-nombre/mocks/`.

## Convención de nombres

Las claves de Jira deben incluirse en el nombre de la rama y en los mensajes de commit. Respetad el prefijo correspondiente a vuestro equipo o historia; en este repositorio se utilizan, entre otros, `DASHG7-nn`, `AAA-nn`, `SEM-nn`, `SB-nn` y `LV8-nn`.

Por ejemplo, para una tarea del Dashboard:

```bash
git checkout -b equipo-07-dashboard-DASHG7-117-actualizar-readmes
git commit -m "docs: actualiza los README (DASHG7-117)"
```

## Recursos compartidos

- `shared/event-schema.json`: esquema común de evento de seguridad (placeholder hasta el acuerdo en la sesión conjunta de arranque).
- `shared/auth-contract.md`: contrato de autenticación (lo publica Identidad).
