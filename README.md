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

Antes de arrancar, edita `.env` y rellena `SIEM_DB_PASSWORD` y las variables `SERVICE_PASSWORD_*` que requiere la integración. Si `SIEM_DB_PASSWORD` está vacía, Docker Compose no arranca. Usa valores locales de prueba y no compartas ni subas el archivo `.env`.

```bash
docker compose up --build
```



Cada módulo responde en `http://localhost:80NN/health` con `{"status":"ok","module":"NN-nombre"}`.
El módulo 8 ejecuta su aplicación Spring Boot en la red compartida y usa una base MySQL interna.
Configura `PENTEST_MYSQL_ROOT_PASSWORD`, `PENTEST_MYSQL_USER` y `PENTEST_MYSQL_PASSWORD` en `.env`;
el preset E2E apunta por defecto al
`/health` del honeypot y permite cambiar objetivo y puertos con `PENTEST_E2E_TARGET_URL`
y `PENTEST_E2E_PORTS`. Para crear el usuario dedicado a la campaña E2E,
configura también `PENTEST_E2E_USER_PASSWORD`; el botón solo aparece para ese
usuario y el endpoint está protegido por su rol. La campaña no prueba
credenciales libremente: ejecuta Nmap TCP acotado, una petición HTTP GET sin
autenticación ni seguimiento de redirecciones, y hasta 10 intentos Hydra con
un diccionario fijo de prueba. La URL introducida debe coincidir en esquema,
host y puerto con el objetivo privado configurado. El objetivo predeterminado
`/health` del honeypot no tiene formulario de login; para usar Hydra, configura
un objetivo de laboratorio privado y su `PENTEST_E2E_HYDRA_FORM`.

## Flujo de trabajo

1. Cada equipo trabaja en su propia rama (`equipo-NN-nombre`).
2. Los cambios llegan a `main` solo mediante **Pull Request**.
3. El CI (`build-and-health` y `event-schema`) debe estar en verde.
4. Solo aprueban los representantes de equipo (grupo `@org-software-ciber-2627/reps`, ver `.github/CODEOWNERS`). Un representante no puede aprobar su propio PR, así que pedid la revisión al representante de otro equipo.
5. Con al menos una aprobación de un representante y CI verde, se fusiona a `main`.

El equipo de Dashboard (`equipo-07-dashboard`) mantiene el CI y la infraestructura compartida (este `docker-compose.yml` y `.github/`), pero **no aprueba ni bloquea el trabajo de los demás equipos**.

## Cómo sustituir vuestro placeholder por el servicio real

Los módulos 1–7 arrancan hoy como contenedores `nginx:alpine` mínimos que solo responden en `/health`.
El módulo 8 ya ejecuta la aplicación Java real y conserva ese endpoint para el CI. Para sustituir otro módulo:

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
