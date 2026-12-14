# Módulo 3 · Honeypot inteligente

- *Equipo propietario:* `equipo-03-honeypot` (Winnie de Pot)
- *Puerto:* `8003`

## Qué hace
Tres servicios señuelo: un login web falso, un SSH falso y un FTP falso. Todos rechazan siempre el acceso. Cada intento se guarda en una base de datos H2 (IP, hora en UTC, servicio, usuario y contraseña o comando), se clasifica (fuerza bruta, credenciales por defecto o escaneo) y se envía al SIEM del grupo 5.

## Qué expone
- `GET /login`: la página del login falso.
- `POST /login`: recibe el intento, lo guarda y lo envía al SIEM.
- `GET /health`: devuelve `{"status":"ok","module":"03-honeypot"}`.
- SSH señuelo en el puerto `2222` y FTP señuelo en el `2121`. En Docker, los tres puertos solo se publican en `127.0.0.1`.
- Hacia el SIEM: `POST /events` con el formato común de evento (ver `contract/`).

## Qué consume
Nada obligatorio. Si el SIEM no responde, los intentos se guardan igual. Para probar el envío hay un mock en `mocks/`.

## Cómo arrancarlo
- *Con Docker* (desde la raíz del repo): `docker compose up --build honeypot` → `http://localhost:8003/login`
- *Sin Docker* (desde `modules/03-honeypot`, con Java 21 o superior): `./mvnw spring-boot:run` → `http://localhost:8080/login`
- *SSH:* `ssh -p 2222 root@localhost` · *FTP:* cualquier cliente FTP contra `localhost:2121`
- *Pruebas:* `./mvnw test`
- *Mock del SIEM:* `java mocks/SiemIdentidadMockServer.java` (escucha `POST /events` en el puerto `8081`)

### Ejecución integrada con el SIEM real (Docker Compose)

En el `docker-compose.yml` de la raíz del repositorio, el servicio `honeypot` tiene configurada la variable `SIEM_URL=http://siem:80/events` y comparte la red interna `honeypot-siem` con el servicio `siem`.

Para levantar ambos servicios juntos desde la raíz del proyecto:

```bash
docker compose up --build siem honeypot
```
### Aislamiento detrás del proxy (HP-89)

El honeypot no tiene salida a internet. Solo está en redes internas (`internal: true`):

| Red | Para qué |
| --- | --- |
| `honeypot-entrada` | Recibe el tráfico del proxy (alias `honeypot-interno`) |
| `honeypot-siem` | Envía los eventos al SIEM |
| `honeypot-identidad` | Pide el token a Identidad |

Desde fuera solo se llega a través de `honeypot-proxy` (nginx sin privilegios), que publica 8003, 2121 y 2222 en `127.0.0.1` igual que antes. En `honeypot-publica` el proxy tiene el alias `honeypot`, así que Pentesting sigue atacando al mismo nombre.

Para no perder la IP del atacante:
- *Web:* el proxy manda `X-Forwarded-For` con la IP de la conexión (sobrescribe la que traiga el atacante) y Spring la usa con `server.forward-headers-strategy=native`.
- *SSH y FTP:* el proxy antepone la cabecera del protocolo PROXY (`proxy_protocol on`). El SSH la lee con `ProxyProtocolAcceptor` de `sshd-contrib`; el FTP la trata como primera línea de la conexión y no responde a ella. Solo vale como primera línea, así que un atacante no puede falsearla.
- El contacto para detectar escaneos se apunta al recibir el primer mensaje o al cerrar la conexión, no al crearla, porque al crearla todavía se ve la IP del proxy.

El proxy no tiene healthcheck para no generar contactos falsos en el detector de escaneos. El healthcheck del honeypot solo consulta `/health` desde dentro del contenedor.

## Perfil dev
La página `/attempts` (ver y borrar intentos) solo existe arrancando con
`./mvnw spring-boot:run -Dspring-boot.run.profiles=dev`.
*Nunca* poner `SPRING_PROFILES_ACTIVE=dev` en Docker: dejaría las credenciales capturadas a la vista.

## Estado
- Hecho: login web, FTP y SSH señuelo (`HP-6`, `HP-2`), registro de intentos, envío al SIEM, detección de fuerza bruta (`HP-12`) y de credenciales por defecto (`HP-25`), aislamiento del contenedor (`HP-30`: puertos solo en local, sin root, red interna con el SIEM) y límites de peticiones y de recursos con resumen de rechazos (`HP-32`).
- Sprint 3: conectar con el SIEM real en Docker (`HP-21`), enviar el resumen de rechazos (`HP-86`), bloquear la salida a internet (`HP-89`), credenciales por defecto en el FTP (`HP-90`) y detectar escaneos (`HP-13`).
- **HP-21 (Hecho):** El honeypot envía los eventos al SIEM real (`http://siem:80/events`) mediante la configuración del `docker-compose.yml` global.
## Configuración de la detección de fuerza bruta

Se configura en `src/main/resources/application.properties`:

| Propiedad | Valor por defecto | Qué hace |
| --- | --- | --- |
| `honeypot.fuerza-bruta.max-intentos` | 5 | Número de intentos de una misma IP a partir del cual se considera fuerza bruta |
| `honeypot.fuerza-bruta.ventana-segundos` | 60 | Ventana de tiempo, en segundos, en la que se cuentan esos intentos |

Los intentos se cuentan por IP sumando todos los servicios señuelo. Solo cuentan los intentos con contraseña: en el FTP, los comandos `USER`, `LIST`, etc. se registran pero no suman. Se etiqueta como `fuerza_bruta` a partir del intento que supera el máximo; los anteriores no se cambian.

Al SIEM se envía como `event_type` la etiqueta guardada en el intento. Si no tiene etiqueta, se envía `intento_login` (acuerdo con el grupo 5, ver `contract/`).

## Límite de peticiones

| Propiedad | Valor por defecto | Qué hace |
| --- | --- | --- |
| `honeypot.rate-limit.max-peticiones` | 10 | Peticiones por segundo y por IP. Las de más reciben 429 y no se guardan. Tiene que ser mayor que el umbral de fuerza bruta |

Las peticiones rechazadas no se guardan como intentos ni se envían al SIEM. Solo se guarda un resumen en la tabla `rechazos_resumen`: una fila por IP, minuto y servicio con el número de rechazos (`HP-88`). Así un ataque de muchas peticiones no llena la BD. Enviar ese resumen al SIEM queda para el Sprint 3 (`HP-86`).

## Configuración de las credenciales por defecto

También en `application.properties`:

| Propiedad | Valor | Qué hace |
| --- | --- | --- |
| `honeypot.credenciales-por-defecto` | `admin:admin,root:root,...` | Lista de credenciales típicas, en formato `usuario:contraseña` separadas por comas |

Para añadir una credencial basta con ponerla en la lista, sin tocar el código. En el login web el usuario es un correo, así que se compara lo que va antes de la @: `admin@loquesea.com` con la contraseña `admin` cuenta como `admin:admin`. Un intento que usa una de ellas se etiqueta como `credenciales_por_defecto` y se envía al SIEM con severidad `high`. Si además es fuerza bruta, gana `fuerza_bruta` (acuerdo con el grupo 5). En el FTP todavía no se comprueba, porque el usuario y la contraseña llegan en comandos distintos.

## Plan de pruebas (Sprints 2 y 3)

Cada criterio de aceptación del sprint tiene al menos una prueba. Las automáticas se lanzan con `.\mvnw.cmd test` (Windows) o `./mvnw test` desde `modules/03-honeypot`, y la CI las pasa en cada PR (job *Honeypot Tests*). Las manuales se hacen antes de cerrar la historia, y el PO deja en Jira lo que ha comprobado.

- **Unitaria:** prueba una clase sola, con mocks.
- **Integración:** arranca Spring con la BD H2 en memoria y los servicios señuelo de verdad.
- **Manual:** con un cliente FTP o SSH, o revisando el `docker-compose.yml` y el contenedor.

En el Sprint 3 el grupo 8 hará pentesting contra el honeypot.

| Historia | Criterio | Prueba | Tipo | CI | Estado |
| --- | --- | --- | --- | --- | --- |
| HP-12 | El sexto intento de una IP en 1 minuto es `fuerza_bruta` | `FuerzaBrutaIntegracionTest`: `elSextoIntentoEsFuerzaBrutaYLosAnterioresNoCambian` y `enElFtpSoloCuentanLosComandosPass` | Integración | Sí | Hecho |
| HP-12 | Los 5 primeros conservan su tipo y no se reenvían | Mismo test y `EventoMapperTest` | Integración y unitaria | Sí | Hecho |
| HP-12 | 5 intentos o menos, o separados, no son fuerza bruta | `cincoIntentosEnUnMinutoNoSonFuerzaBruta` y `seisIntentosSeparadosMasDeUnMinutoNoSonFuerzaBruta` | Integración | Sí | Hecho |
| HP-12 | El umbral se cambia en la configuración | `FuerzaBrutaConfigTest` y `ClasificadorAtaquesServiceTest` | Unitaria | Sí | Hecho |
| HP-6 | Banner de bienvenida | `FtpHoneypotIntegrationTest` comprueba el 220 | Integración | Sí | Hecho |
| HP-6 | El acceso siempre se rechaza | Cliente FTP contra `127.0.0.1:2121`: tras USER y PASS responde 530 | Manual | No | Hecho |
| HP-6 | USER, PASS y LIST quedan registrados | `FtpHoneypotIntegrationTest` (LIST, CWD y RETR) y `FuerzaBrutaIntegracionTest` (USER y PASS) | Integración | Sí | Hecho |
| HP-6 | Nunca devuelve archivos reales | `FtpHoneypotIntegrationTest`: RETR sin login devuelve 530 | Integración | Sí | Hecho |
| HP-2 | Banner realista y pide credenciales | `ssh -p 2222 prueba@127.0.0.1`: sale `OpenSSH_8.9p1 Ubuntu` y pide contraseña | Manual | No | Hecho |
| HP-2 | Siempre rechaza y nunca da terminal | Mismo `ssh`: vuelve a pedir la contraseña | Manual | No | Hecho |
| HP-2 | Registra usuario y contraseña | `SshAttemptRecorderTest`: `unIntentoConContrasenaSeGuardaClasificado` y `unIntentoConClavePublicaNoGuardaContrasena` (`HP-67`) | Unitaria | Sí | Hecho |
| HP-2 | Los intentos SSH suman para la fuerza bruta | `SshAttemptRecorderIntegracionTest`: `elSextoIntentoSshEsFuerzaBruta` (`HP-67`) | Integración | Sí | Hecho |
| HP-2 | Usa una librería SSH existente | `pom.xml`: Apache MINA SSHD | Revisión | No | Hecho |
| HP-2 (HP-69) | La huella SSH no cambia al recrear el contenedor | `ssh-keyscan -p 2222 127.0.0.1` antes y después de `docker compose down` y `up` | Manual | No | Hecho |
| HP-25 | Una credencial de la lista se etiqueta `credenciales_por_defecto` | `ClasificadorAtaquesServiceTest` (también con correo) y `CredencialesPorDefectoIntegracionTest` | Unitaria e integración | Sí | Hecho |
| HP-25 | La lista se amplía sin cambiar el código | `CredencialesPorDefectoConfigTest` | Unitaria | Sí | Hecho |
| HP-25 | Si es fuerza bruta y credencial por defecto a la vez, prevalece `fuerza_bruta` | `ClasificadorAtaquesServiceTest`: `siAdemasEsFuerzaBrutaGanaFuerzaBruta` | Unitaria | Sí | Hecho |
| HP-30 | Solo expone los puertos señuelo y solo en el entorno | `docker compose ps`: 8003, 2121 y 2222 solo en `127.0.0.1` (PR #20) | Manual | No | Hecho |
| HP-30 | No corre como root ni ve credenciales de otros módulos | `docker compose exec honeypot id` (usuario `http`) y revisar sus variables de entorno | Manual | No | Hecho |
| HP-30 | Solo alcanza al SIEM; la conexión a otros módulos falla | `docker compose exec honeypot wget -qO- http://siem/health` funciona y lo mismo contra otro módulo falla (`HP-68`, PR #26). La salida a internet queda para el Sprint 3 (`HP-89`) | Manual | No | Hecho |
| HP-32 | Más de 10 peticiones por segundo devuelven 429 | `IpRateLimiterServiceTest`: `laPeticionOnceEnElMismoSegundoSeRechaza` (`HP-71`, PR #18) | Unitaria | Sí | Hecho |
| HP-32 | Pasan al menos 6 antes de rechazar | Mismo test: pasan 10 y la 11 se rechaza; `cadaIpTieneSuPropioLimite` | Unitaria | Sí | Hecho |
| HP-32 | Resumen de rechazos en la BD | `RechazoResumenServiceIntegracionTest`: `variosRechazosEnElMismoMinutoSonUnSoloRegistro` y `otroMinutoEsOtroRegistro` (`HP-88`) | Integración | Sí | Hecho |
| HP-32 | Límites de CPU y memoria | Revisar el compose y `docker stats` (`HP-72`, PR #22) | Manual | No | Hecho |
| HP-32 | El resto de módulos sigue funcionando | Lanzar una ráfaga y comprobar el `/health` de otros módulos (`HP-73`) | Manual | No | Hecho |
| HP-22 | Si el SIEM no responde o da error, el evento queda pendiente | `SiemSenderServiceTest`: `siElSiemNoRespondeElEventoQuedaPendiente` y `siElSiemDaErrorElEventoQuedaPendiente` | Unitaria | Sí | Hecho |
| HP-22 | Cuando el SIEM vuelve, los pendientes se reenvían en orden | `ReintentoSiemServiceTest`: `cuandoElSiemVuelveLosPendientesLleganEnOrden` y `siFallaUnoSeParaParaNoDesordenar` | Unitaria | Sí | Hecho |
| HP-22 | Con el SIEM caído no se pierde ningún evento | Mock apagado, 3 intentos en `/login`; al encender el mock llegan los 3 en orden en menos de 30 s | Manual | No | Hecho |
| HP-21 | El honeypot envía eventos al SIEM real en Docker Compose | `docker compose up --build siem honeypot`, intento en `/login` y verificación de envío a `http://siem:80/events` y consulta en `GET http://localhost:8005/events` | Manual | No | Hecho |
| HP-90 (HP-93) | El FTP recuerda el USER de cada sesión, un USER nuevo sustituye al anterior y se olvida al cerrar la conexión | `FtpUsuarioSesionTest` (5 pruebas, una por criterio de HP-93) | Unitaria | Sí | Hecho |
| HP-90 | USER y PASS de la lista en la misma sesión se etiquetan `credenciales_por_defecto` | `FtpCredencialesPorDefectoIntegracionTest`: `userYPassDeLaListaSeEtiquetanComoCredencialesPorDefecto` y `unaParejaQueNoEstaEnLaListaNoSeEtiqueta`; `FtpEventServiceSiemTest`: llega al SIEM con esa etiqueta | Integración y unitaria | Sí | Hecho |
| HP-90 | Si además es fuerza bruta, prevalece `fuerza_bruta` | `FtpCredencialesPorDefectoIntegracionTest`: `siAdemasEsFuerzaBrutaGanaFuerzaBruta` | Integración | Sí | Hecho |
| HP-90 | Un PASS sin USER previo se registra sin la etiqueta de credenciales | `FtpCredencialesPorDefectoIntegracionTest`: `unPassSinUserPrevioNoSeEtiquetaComoCredencialPorDefecto`; `FtpPassConUsuarioTest`: `unPassSinUserPrevioLlegaSinUsuarioYResponde530` | Integración y unitaria | Sí | Hecho |
| HP-89 | El honeypot no tiene salida a internet | `docker compose exec honeypot wget -qO- http://example.com` falla (no resuelve el nombre) | Manual | No | Hecho |
| HP-89 | Sigue llegando al SIEM y a Identidad | `docker compose exec honeypot wget -qO- http://siem/health` y `http://identidad/health` responden | Manual | No | Hecho |
| HP-89 | Los 3 servicios funcionan a través del proxy | Login en `http://127.0.0.1:8003/login`, `ssh -p 2222 prueba@127.0.0.1` y `curl.exe --user root:toor ftp://127.0.0.1:2121/` con `honeypot-proxy` levantado | Manual | No | Hecho |
| HP-89 (HP-122) | Llega la IP real del atacante, no la del proxy | `IpRealWebTest`, `SshHoneypotServerProxyTest` y `FtpHoneypotProxyTest`; en Docker los logs muestran la puerta de enlace de `honeypot-publica` y no la IP del proxy | Integración y manual | Sí | Hecho |
| HP-89 (HP-122) | Una cabecera PROXY que no es la primera línea no cambia la IP | `FtpHoneypotProxyTest`: `unaCabeceraProxyTardiaNoCambiaLaIp` | Unitaria | Sí | Hecho |
| HP-89 (HP-123) | El honeypot aparece sano aunque tarde en arrancar | `docker compose up -d honeypot` y `docker compose ps`: `(healthy)` sin errores de dependencias | Manual | No | Hecho |
| HP-13 | Una IP que toca 2 o más servicios en 5 minutos genera un evento `escaneo` | `DetectorEscaneoServiceTest`: `escaneoTcpSimuladoConSocketsJavaEnDosPuertosGeneraEvento` | Integración | Sí | Hecho |
| HP-13 | Una conexión que se cierra sin credenciales cuenta como escaneo | `unaSolaConexionFTPSeGuardaYSeEnviaAlSiemComoEscaneo`, `unaSolaConexionSSHSinCredencialesSeGuardaComoEscaneo` y `cerrarFTPDespuesDeEnviarCredencialesNoGeneraEscaneoPorConexionUnica` | Integración | Sí | Hecho |
| HP-13 | Detrás del proxy se usa la IP real del atacante, no la del proxy | `cierreSinCredencialesAceptaLaIpRealDistintaDeLaIpDelProxy` | Integración | Sí | Hecho |
