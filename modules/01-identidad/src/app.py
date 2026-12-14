"""Módulo 1 · Identidad y secretos: servicio HTTP completo en un único fichero (contrato v1.5.0).

Sprint 1: GET /health, POST /auth/register (AAA-18), POST /auth/login (AAA-3) y emisión del
token (AAA-19). Además incluye GET /auth/validate (adelanta AAA-20) y GET /secrets/{clave}
(adelanta AAA-15/16), porque el contrato ya los publica.

REGLA DE ORO: el repositorio es público. Aquí NO hay claves, contraseñas ni secretos, ni
siquiera «de ejemplo». Todo sale de variables de entorno y, si falta una obligatoria, el
endpoint que la necesita responde 500 (pero /health sigue en 200 para no romper el CI).

Variables de entorno:
  JWT_SECRET_KEY      clave de firma del JWT (obligatoria para registro, login, validate, secrets)
  AES_KEY             clave AES-256 en base64 de 32 bytes aleatorios (obligatoria para /secrets)
  DATABASE_URL        opcional; por defecto sqlite:///identidad.db (en el compose, sqlite:////data/identidad.db
                      sobre el volumen identidad-data, para que usuarios y tokens revocados sobrevivan a reinicios)
  TRUSTED_PROXY_HOPS  opcional; nº de proxies de confianza delante (0 = ninguno, por defecto)
  JWT_EXPIRES_SECONDS opcional; por defecto 1800 (30 minutos, como dice el contrato)
  IDS_URL             opcional; destino del envío de logs (por defecto http://ids/logs)
  IDS_RETRY_SECONDS   opcional; espera base entre reintentos de envío al IDS (por defecto 30)
  IDS_REINTENTOS      opcional; "0" desactiva el hilo de reintentos (lo usan los tests)
  ADMIN_PASSWORD      opcional; si existe se crea la cuenta "admin"
  SERVICE_PASSWORD    opcional y TRANSITORIA; si existe se crea la cuenta compartida "servicio"
                      (se retirará cuando IDS y SIEM usen su cuenta propia)
  SERVICE_PASSWORD_IDS, _HONEYPOT, _ESCANER, _PENTESTING, _SOAR, _SIEM
                      opcionales; si existen se crean las cuentas de rol servicio "svc-ids",
                      "svc-honeypot", "svc-escaner", "svc-pentesting", "svc-soar" y "svc-siem"
  SECRET_SIEM_DB_PASSWORD
                      opcional; si existe se guarda cifrado como secreto "siem_db_password" (dueño svc-siem)
  SECRET_DB_PASSWORD, SECRET_API_KEY, SECRET_JWT_SECRET
                      opcionales; secretos de demostración (dueño: cuenta "servicio")
"""
import base64
import os
import math
import re
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone

import requests as http_client
from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_jwt_extended import (JWTManager, create_access_token, decode_token,
                                get_jwt, verify_jwt_in_request)
from flask_jwt_extended.exceptions import JWTExtendedException
from flask_sqlalchemy import SQLAlchemy
from jwt.exceptions import PyJWTError
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from crypto import decrypt, encrypt

try:
    import fcntl  # solo Linux/macOS (el contenedor); en Windows no existe
except ImportError:
    fcntl = None


class ConfigError(RuntimeError):
    """Falta configuración obligatoria (clave JWT o clave AES)."""


def _load_aes_key():
    """AES_KEY = base64 de exactamente 32 bytes aleatorios. Si falta o no es válida, None."""
    raw = os.environ.get("AES_KEY")
    if not raw:
        return None
    try:
        key = base64.b64decode(raw, validate=True)
    except ValueError:
        return None
    return key if len(key) == 32 else None


app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY")  # sin valor por defecto
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = int(os.environ.get("JWT_EXPIRES_SECONDS", 1800))
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///identidad.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["AES_KEY"] = _load_aes_key()  # sin valor por defecto

# La IP real del cliente se obtiene de X-Forwarded-For solo cuando hay proxies de confianza
# declarados. Sin proxy (TRUSTED_PROXY_HOPS=0, valor por defecto) se usa la IP de la conexión
# TCP directa: nadie puede falsificar su IP poniendo lo que quiera en X-Forwarded-For.
# Con TRUSTED_PROXY_HOPS=1 (nginx delante), ProxyFix extrae la IP del cliente del header
# X-Forwarded-For y la pone en request.remote_addr, que es lo que usa registrar_evento().
TRUSTED_PROXY_HOPS = int(os.environ.get("TRUSTED_PROXY_HOPS", "0"))
if TRUSTED_PROXY_HOPS > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXY_HOPS)

db  = SQLAlchemy(app)
jwt = JWTManager(app)

# CORS restringido al dashboard (puerto 8007). Solo los endpoints de autenticación que llama
# el navegador lo necesitan: login, registro, validación de sesión y cierre de sesión.
CORS(app, resources={
    r"/auth/login":    {"origins": "http://localhost:8007"},
    r"/auth/register": {"origins": "http://localhost:8007"},
    r"/auth/validate": {"origins": "http://localhost:8007"},
    r"/auth/logout":   {"origins": "http://localhost:8007"},
})

# Roles del contrato (shared/auth-contract.md). Los usuarios registrados nacen como "analista".
ROLES = ("admin", "analista", "servicio")
DEFAULT_ROLE = "analista"
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
CLAVE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
EVENTOS = ("login_ok", "login_failed", "invalid_user", "secret_read", "secret_denied", "limit_exceeded", "secret_rotated", "secret_rotation_denied")

IDS_URL   = os.environ.get("IDS_URL", "http://ids/logs")
_LOG_HOST = "identidad"  # fijo: el contenido de raw_line debe ser idéntico en cada reintento
ids_lock  = threading.Lock()

IDS_RETRY_SECONDS = int(os.environ.get("IDS_RETRY_SECONDS", "30"))  # espera base entre reintentos
IDS_RETRY_MIN_AGE = 10  # un evento pendiente solo cuenta como fallo si tiene más de 10 s
_LOCK_PATH = os.path.join(tempfile.gettempdir(), "identidad-ids-reintentos.lock")


# Caracteres que rompen el formato key=value en syslog: controles, espacio y '='
_LOG_UNSAFE = re.compile(r'[\x00-\x1f\x7f =]')


def _sanitize_log_field(value):
    """Percent-encodes space, '=' y controles para evitar inyección de campos en syslog."""
    return _LOG_UNSAFE.sub(lambda m: f"%{ord(m.group()):02X}", value)


# ── Modelos ───────────────────────────────────────────────────────────────────

class User(db.Model):
    __tablename__ = "users"
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(50),  unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role          = db.Column(db.String(20),  nullable=False, default=DEFAULT_ROLE)

    def set_password(self, pw):   self.password_hash = generate_password_hash(pw)
    def check_password(self, pw): return check_password_hash(self.password_hash, pw)
    def to_dict(self):            return {"id": self.id, "username": self.username, "email": self.email, "role": self.role}


class Secret(db.Model):
    __tablename__    = "secrets"
    id               = db.Column(db.Integer, primary_key=True)
    clave            = db.Column(db.String(100), unique=True, nullable=False)
    valor_encriptado = db.Column(db.Text,        nullable=False)
    iv               = db.Column(db.String(64),  nullable=False)
    tag              = db.Column(db.String(64),  nullable=False)
    # Cuenta (username) que puede leer el secreto. Sin dueño, no lo lee nadie (contrato 1.4.0).
    dueno            = db.Column(db.String(50),  nullable=True)


class TokenBlocklist(db.Model):
    __tablename__ = "token_blocklist"
    id         = db.Column(db.Integer, primary_key=True)
    jti        = db.Column(db.String(36), unique=True, nullable=False, index=True)
    revoked_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class AuditLog(db.Model):
    """Registro de auditoría de seguridad (AAA-57/58). NUNCA guarda contraseñas, tokens ni valores de secretos."""
    __tablename__ = "audit_log"
    id          = db.Column(db.Integer, primary_key=True)
    timestamp   = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))  # UTC
    event_type  = db.Column(db.String(30), nullable=False, index=True)   # ver EVENTOS
    result      = db.Column(db.String(10), nullable=False)               # "ok" | "fail"
    username    = db.Column(db.String(50), nullable=True)
    role        = db.Column(db.String(20), nullable=True)
    source_ip   = db.Column(db.String(45), nullable=False)
    source_port = db.Column(db.Integer,    nullable=True)
    clave       = db.Column(db.String(100), nullable=True)               # nombre del secreto, jamás su valor
    enviado     = db.Column(db.Boolean, nullable=False, default=False)   # ya enviado al IDS (AAA-83)

    @property
    def log_id(self):
        """Id estable para el IDS: g1-log-<ms>-<id de fila>. No se repite ni tras reiniciar."""
        ms = int(self.timestamp.replace(tzinfo=timezone.utc).timestamp() * 1000)
        return f"g1-log-{ms}-{self.id}"

    def to_dict(self):
        return {
            "id": self.id, "timestamp": self.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event_type": self.event_type, "result": self.result, "username": self.username,
            "role": self.role, "source_ip": self.source_ip, "source_port": self.source_port,
            "clave": self.clave,
            "enviado": self.enviado,
        }


# ── Datos iniciales: SOLO desde variables de entorno, nunca escritos en el código ──

# (username, email, rol, variable de entorno con la contraseña)
CUENTAS = (
    ("admin",    "admin@ciberurjc.local",    "admin",    "ADMIN_PASSWORD"),
    # Cuenta compartida TRANSITORIA: la usan hoy IDS (IDS_SERVICE_USERNAME) y el CI del SIEM.
    ("servicio", "servicio@ciberurjc.local", "servicio", "SERVICE_PASSWORD"),
    # Una cuenta de servicio por módulo (AAA-113, contrato 1.4.0)
    ("svc-ids",        "svc-ids@ciberurjc.local",        "servicio", "SERVICE_PASSWORD_IDS"),
    ("svc-honeypot",   "svc-honeypot@ciberurjc.local",   "servicio", "SERVICE_PASSWORD_HONEYPOT"),
    ("svc-escaner",    "svc-escaner@ciberurjc.local",    "servicio", "SERVICE_PASSWORD_ESCANER"),
    ("svc-pentesting", "svc-pentesting@ciberurjc.local", "servicio", "SERVICE_PASSWORD_PENTESTING"),
    ("svc-soar",       "svc-soar@ciberurjc.local",       "servicio", "SERVICE_PASSWORD_SOAR"),
    ("svc-siem",       "svc-siem@ciberurjc.local",       "servicio", "SERVICE_PASSWORD_SIEM"),
)
# Nombres que el registro público no puede usar (nadie puede adelantarse a una cuenta sembrada)
USUARIOS_RESERVADOS = frozenset(c[0] for c in CUENTAS)
EMAILS_RESERVADOS = frozenset(c[1] for c in CUENTAS)

# (clave del secreto, variable de entorno con su valor, cuenta dueña). Todo secreto tiene dueño:
# solo esa cuenta lo lee; cualquier otra cuenta servicio recibe 403 (contrato 1.4.0).
SECRETOS = (
    ("siem_db_password", "SECRET_SIEM_DB_PASSWORD", "svc-siem"),
    # Secretos de demostración del Sprint 1: los conserva la cuenta transitoria "servicio"
    ("db_password",      "SECRET_DB_PASSWORD",      "servicio"),
    ("api_key",          "SECRET_API_KEY",          "servicio"),
    ("jwt_secret",       "SECRET_JWT_SECRET",       "servicio"),
)


def seed():
    """Crea o actualiza cuentas y secretos a partir de sus variables de entorno.

    Con la base de datos en un volumen (AAA-106) los datos sobreviven a los reinicios, así que
    el entorno manda: si una variable cambia, la cuenta o el secreto se actualiza al arrancar.
    Una variable vacía o ausente no borra nada.
    """
    for username, email, role, env_var in CUENTAS:
        password = os.environ.get(env_var)
        if not password:
            continue
        user = User.query.filter_by(username=username).first()
        if not user:
            user = User(username=username, email=email, role=role)
            user.set_password(password)
            db.session.add(user)
            continue
        if not user.check_password(password):
            user.set_password(password)
        user.role = role  # una cuenta sembrada siempre conserva su rol

    aes_key = app.config.get("AES_KEY")
    if aes_key:
        for clave, env_var, dueno in SECRETOS:
            valor = os.environ.get(env_var)
            existente = Secret.query.filter_by(clave=clave).first()
            if existente:
                existente.dueno = dueno  # bases de datos anteriores a 1.4.0: asigna el dueño
            if valor:
                # Se vuelve a cifrar en cada arranque: recoge un valor nuevo del entorno o una AES_KEY rotada
                enc, iv, tag = encrypt(valor, aes_key)
                if existente:
                    existente.valor_encriptado, existente.iv, existente.tag = enc, iv, tag
                else:
                    db.session.add(Secret(clave=clave, valor_encriptado=enc, iv=iv, tag=tag, dueno=dueno))

    db.session.commit()


def migrar_esquema():
    """Añade la columna 'dueno' a una tabla secrets creada antes de 1.4.0 (create_all no altera tablas)."""
    columnas = [c["name"] for c in inspect(db.engine).get_columns("secrets")]
    if "dueno" not in columnas:
        with db.engine.begin() as conexion:
            conexion.execute(text("ALTER TABLE secrets ADD COLUMN dueno VARCHAR(50)"))


with app.app_context():
    db.create_all()
    migrar_esquema()
    seed()


@jwt.token_in_blocklist_loader
def _check_token_revoked(_jwt_header, jwt_payload):
    return TokenBlocklist.query.filter_by(jti=jwt_payload["jti"]).first() is not None


# ── Ayudantes ─────────────────────────────────────────────────────────────────

# Hash de relleno: se usa cuando el usuario no existe para que el login tarde parecido
# exista o no la cuenta (evita enumerar usuarios por tiempo de respuesta).
_DUMMY_HASH = generate_password_hash("contrasena-de-relleno")


def require_jwt_key():
    if not app.config.get("JWT_SECRET_KEY"):
        raise ConfigError("La variable de entorno JWT_SECRET_KEY no está definida")


def get_aes_key():
    key = app.config.get("AES_KEY")
    if not key:
        raise ConfigError("AES_KEY no está definida o no es base64 de 32 bytes")
    return key


def _format_raw_line(log):
    """Línea syslog al estilo OpenSSH para que el IDS active las reglas (P004, etc.).

    Mapeo de eventos a mensajes reconocidos por log_parser.py del IDS:
      login_failed  → Failed password for <user> from <ip> port <port> ssh2
      invalid_user  → Failed password for invalid user <user> from <ip> port <port> ssh2
      login_ok      → Accepted password for <user> from <ip> port <port> ssh2
      limit_exceeded→ authentication attempts exceeded from <ip> port <port>
      otros         → mensaje genérico (secret_read, secret_denied, …)
    """
    ts = log.timestamp
    prefix = ts.strftime("%b") + " " + str(ts.day).rjust(2) + ts.strftime(" %H:%M:%S")

    ip = _sanitize_log_field(log.source_ip or "unknown")
    port_part = f" port {log.source_port}" if log.source_port else ""
    user = _sanitize_log_field(log.username) if log.username else "unknown"

    if log.event_type == "login_ok":
        message = f"Accepted password for {user} from {ip}{port_part} ssh2"
    elif log.event_type == "login_failed":
        message = f"Failed password for {user} from {ip}{port_part} ssh2"
    elif log.event_type == "invalid_user":
        # "Failed password for invalid user" activa event_type=failed_login en el IDS
        # y hace que P004 cuente también los intentos con usuario inexistente.
        message = f"Failed password for invalid user {user} from {ip}{port_part} ssh2"
    elif log.event_type == "limit_exceeded":
        message = f"authentication attempts exceeded from {ip}{port_part}"
    else:
        # secret_read, secret_denied, secret_rotated, secret_rotation_denied: sin equivalente OpenSSH → mensaje informativo genérico
        # Todo valor que pueda venir del usuario se sanea (la clave de un secreto denegado llega
        # sin validar): sin espacios ni saltos de línea no puede fabricar una línea de login falsa.
        parts = [f"event={_sanitize_log_field(log.event_type)}", f"result={_sanitize_log_field(log.result)}"]
        if log.username:
            parts.append(f"user={_sanitize_log_field(log.username)}")
        parts.append(f"from={ip}")
        if log.clave:
            parts.append(f"clave={_sanitize_log_field(log.clave)}")
        message = " ".join(parts)

    # host fijo y "pid" = id de la fila: así la misma línea sale igual tras reiniciar el servicio.
    return f"{prefix} {_LOG_HOST} identidad[{log.id}]: {message}"


def enviar_lote_al_ids():
    """Consulta los registros pendientes y los envía en lotes al IDS (AAA-84)."""
    if not ids_lock.acquire(blocking=False):
        return 0

    try:
        total_enviados = 0
        while True:
            pendientes = (
                AuditLog.query
                .filter_by(enviado=False)
                .order_by(AuditLog.timestamp.asc(), AuditLog.id.asc())
                .limit(200)
                .all()
            )
            if not pendientes:
                break

            payload = {
                "source": "01-identidad",
                "logs": [
                    {"id": log.log_id, "raw_line": _format_raw_line(log)}
                    for log in pendientes
                ],
            }
            try:
                resp = http_client.post(IDS_URL, json=payload, timeout=2)
                # El contrato del IDS define 202 como único éxito. Un 200 no lo es: puede ser un
                # servidor equivocado (p. ej. el contenedor placeholder) que descarta los logs.
                if resp.status_code == 202:
                    for log in pendientes:
                        log.enviado = True
                    db.session.commit()
                    total_enviados += len(pendientes)
                else:
                    if resp.status_code in (400, 413, 415):
                        tipo = "rechazo permanente (hay que corregir el payload; reintentar no lo arregla)"
                    else:
                        tipo = "respuesta inesperada o error temporal (se reintentará)"
                    app.logger.error(f"IDS: {tipo}: {resp.status_code} - {resp.text}")
                    break
            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Error de red conectando al IDS: {e}")
                break
        return total_enviados
    finally:
        ids_lock.release()



def _enviar_al_ids(_log=None):
    """Dispara el envío del lote pendiente al IDS en segundo plano sin bloquear el endpoint."""
    def _send():
        with app.app_context():
            enviar_lote_al_ids()

    threading.Thread(target=_send, daemon=True).start()

def _espera_reintento(fallos):
    return min(IDS_RETRY_SECONDS * 2 ** fallos, 300)  # 30, 60, 120, 240, 300 s


def _hay_pendientes_antiguos():
    limite = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=IDS_RETRY_MIN_AGE)
    return db.session.query(AuditLog.id).filter(
        AuditLog.enviado.is_(False), AuditLog.timestamp <= limite
    ).first() is not None


def _con_candado(funcion):
    """Ejecuta funcion() solo si ningún otro proceso del contenedor está reintentando.
    Devuelve None si otro proceso tiene el candado."""
    if fcntl is None:
        return funcion()
    with open(_LOCK_PATH, "a+") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return None
        try:
            return funcion()
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _ciclo_reintento():
    """Un intento de vaciar la cola. True si no queda nada pendiente (o ya lo hace otro proceso)."""
    with app.app_context():
        if _con_candado(enviar_lote_al_ids) is None:
            return True
        return not _hay_pendientes_antiguos()


def _bucle_reintentos():
    fallos = 0
    while True:
        time.sleep(_espera_reintento(fallos))
        try:
            ok = _ciclo_reintento()
        except Exception:
            ok = False
        fallos = 0 if ok else min(fallos + 1, 4)  # IDS caído: espera cada vez mayor


_reintentos_pid = None
_reintentos_lock = threading.Lock()


@app.before_request
def _arrancar_reintentos_en_este_proceso():
    """Arranca el hilo de reintentos una vez por proceso (con gunicorn --preload, uno por worker)."""
    global _reintentos_pid
    if os.environ.get("IDS_REINTENTOS", "1") != "1" or _reintentos_pid == os.getpid():
        return
    with _reintentos_lock:
        if _reintentos_pid != os.getpid():
            _reintentos_pid = os.getpid()
            threading.Thread(target=_bucle_reintentos, daemon=True, name="ids-reintentos").start()



def registrar_evento(event_type, result, username=None, role=None, clave=None):
    """Guarda un evento de auditoría y lo reenvía al IDS. Un fallo aquí nunca debe tumbar el endpoint."""
    try:
        puerto = request.environ.get("REMOTE_PORT")
        log = AuditLog(
            event_type=event_type, result=result,
            username=username[:50] if username else None, role=role, clave=clave,
            # Con TRUSTED_PROXY_HOPS>0, ProxyFix ya resolvió request.remote_addr a la IP
            # real del cliente leyendo X-Forwarded-For. Con TRUSTED_PROXY_HOPS=0 se usa la
            # IP de la conexión TCP directa y X-Forwarded-For se ignora (no es falsificable).
            source_ip=request.remote_addr or "unknown",
            source_port=int(puerto) if puerto and str(puerto).isdigit() and not TRUSTED_PROXY_HOPS else None,
        )
        db.session.add(log)
        db.session.commit()
        _enviar_al_ids(log)
    except Exception:
        db.session.rollback()

def registrar_evento_login(event_type, result, username=None, role=None, ip=None):
    """Registra un evento de login; propaga los errores de persistencia."""
    puerto = request.environ.get("REMOTE_PORT")
    log = AuditLog(
        event_type=event_type,
        result=result,
        username=username[:50] if username else None,
        role=role,
        source_ip=ip or request.remote_addr or "unknown",
        source_port=(
            int(puerto)
            if puerto and str(puerto).isdigit() and not TRUSTED_PROXY_HOPS
            else None
        ),
    )
    db.session.add(log)
    # Si falla, la excepción llega al endpoint,
    # se evita que puedas autenticarte sin registrar los fallos
    db.session.commit()
    _enviar_al_ids(log)

def crear_token(user):
    """JWT HS256 con sub (nombre de usuario), role, user_id, iat y exp (30 min por defecto)."""
    require_jwt_key()
    return create_access_token(
        identity=user.username, additional_claims={"role": user.role, "user_id": user.id}
    )


def validar_registro(data):
    """Devuelve un mensaje de error o None si los datos son válidos."""
    if not isinstance(data, dict):
        return "El cuerpo debe ser un JSON con username, email y password"
    username, password, email = data.get("username"), data.get("password"), data.get("email")
    if not all(isinstance(v, str) and v for v in (username, password, email)):
        return "Faltan campos obligatorios: username, email y password"
    if not 3 <= len(username) <= 50:
        return "El username debe tener entre 3 y 50 caracteres"
    if not 8 <= len(password) <= 128:
        return "La contraseña debe tener entre 8 y 128 caracteres"
    if not EMAIL_RE.match(email):
        return "El email no tiene un formato válido"
    return None


def check_auth(required_roles=None):
    """Valida el JWT del request. Misma lógica que expone GET /auth/validate."""
    require_jwt_key()
    try:
        verify_jwt_in_request()
    except (JWTExtendedException, PyJWTError):
        return None, ("Token inválido, expirado o ausente", 401)
    claims = get_jwt()
    if required_roles and claims.get("role") not in required_roles:
        return None, ("El rol no tiene permiso para este recurso", 403)
    return claims, None

MAX_LOGIN_FAILURES = 5
LOGIN_WINDOW = timedelta(minutes=15)

def obtener_bloqueo_login(username, ip):
    """Calcula cuánto tiempo queda de bloqueo para una pareja usuario + IP."""
    ahora = datetime.now(timezone.utc).replace(tzinfo=None)
    desde = ahora - LOGIN_WINDOW
    fallos = (
        AuditLog.query
        .filter(
            AuditLog.username == username[:50],
            AuditLog.source_ip == ip,
            AuditLog.result == "fail",
            AuditLog.event_type.in_(("login_failed", "invalid_user")),
            AuditLog.timestamp >= desde,
            AuditLog.timestamp <= ahora,
        )
        .order_by(AuditLog.timestamp.desc())
        .limit(MAX_LOGIN_FAILURES)
        .all()
    )
    if len(fallos) < MAX_LOGIN_FAILURES:
        return 0
    # El fallo más antiguo de los cinco más recientes determina cuándo vuelve a haber menos de cinco fallos en la ventana.
    expiracion = fallos[-1].timestamp + LOGIN_WINDOW
    restante = math.ceil((expiracion - ahora).total_seconds())
    return max(0, restante)

# ── Auth ──────────────────────────────────────────────────────────────────────

@app.post("/auth/register")
def register():
    require_jwt_key()  # falla antes de tocar la base de datos si falta la clave
    data = request.get_json(silent=True)
    error = validar_registro(data)
    if error:
        return jsonify(error=error), 400
    if data["username"].strip().lower() in USUARIOS_RESERVADOS or data["email"].strip().lower() in EMAILS_RESERVADOS:
        return jsonify(error="El usuario o el email ya existen"), 409
    user = User(username=data["username"], email=data["email"].lower())
    user.set_password(data["password"])
    db.session.add(user)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify(error="El usuario o el email ya existen"), 409
    return jsonify(token=crear_token(user), user=user.to_dict()), 201


@app.post("/auth/login")
def login():
    require_jwt_key()
    data = request.get_json(silent=True)
    username = data.get("username") if isinstance(data, dict) else None
    password = data.get("password") if isinstance(data, dict) else None
    if not (isinstance(username, str) and username and isinstance(password, str) and password):
        return jsonify(error="Falta el nombre de usuario o la contraseña"), 400
    ip = request.remote_addr or "unknown"
    try:
        # Consultar el bloqueo ANTES de verificar la contraseña.
        espera = obtener_bloqueo_login(username, ip)
        if espera > 0:
            # El bloqueo ya está activo: no registrar otro limit_exceeded.
            respuesta = jsonify(error="Demasiados intentos. Inténtalo más tarde.")
            respuesta.headers["Retry-After"] = str(espera)
            return respuesta, 429
        user = User.query.filter_by(username=username).first()
        if user is None:
            check_password_hash(_DUMMY_HASH, password)  # tiempo parecido exista o no la cuenta
            registrar_evento_login("invalid_user", "fail", username=username,ip=ip)
        elif not user.check_password(password):
            registrar_evento_login("login_failed", "fail", username=user.username, role=user.role,ip=ip)
        else:
            registrar_evento_login("login_ok", "ok", username=user.username, role=user.role,ip=ip)
            return jsonify(token=crear_token(user), user=user.to_dict()), 200
        # Tras registrar el fallo, comprobar si acaba de alcanzarse el límite.
        espera = obtener_bloqueo_login(username, ip)
        if espera > 0:
            registrar_evento_login("limit_exceeded", "fail", username=username, ip=ip)
            respuesta = jsonify(error="Demasiados intentos. Inténtalo más tarde.")
            respuesta.headers["Retry-After"] = str(espera)
            return respuesta, 429
        return jsonify(error="Usuario o contraseña incorrectos"), 401
    except Exception:
        db.session.rollback()
        app.logger.exception("Error al procesar el login")
        return jsonify(error="Error no esperado"), 500
    


@app.post("/auth/logout")
def logout():
    """Revoca el token actual insertando su JTI en la blocklist."""
    claims, err = check_auth()
    if err:
        return jsonify(error=err[0]), err[1]

    jti = claims["jti"]
    # Solo lo insertamos si no existe ya (evita errores de integridad)
    if not TokenBlocklist.query.filter_by(jti=jti).first():
        db.session.add(TokenBlocklist(jti=jti))
        db.session.commit()

    return jsonify(message="Token revocado"), 200


@app.get("/auth/validate")
def validate():
    claims, err = check_auth()
    if err:
        return jsonify(error=err[0], valid=False), err[1]
    return jsonify(valid=True, user_id=claims.get("user_id"), username=claims["sub"], role=claims.get("role"))


# ── Secretos ──────────────────────────────────────────────────────────────────

@app.get("/secrets/<clave>")
def leer_secreto(clave):
    claims, err = check_auth(required_roles=["servicio"])
    if err:
        # solo se audita si hay token válido (403); sin token (401) no sabemos quién es
        if err[1] == 403:
            registrar_evento("secret_denied", "fail", username=get_jwt().get("sub"),
                             role=get_jwt().get("role"), clave=clave[:100])
        return jsonify(error=err[0]), err[1]
    if not CLAVE_RE.match(clave):
        return jsonify(error="Clave no válida"), 400
    secret = Secret.query.filter_by(clave=clave).first()
    if not secret:
        registrar_evento("secret_denied", "fail", username=claims["sub"], role=claims.get("role"), clave=clave)
        return jsonify(error="No se encontró un secreto para esa clave"), 404
    if secret.dueno != claims["sub"]:
        # Todo secreto tiene un módulo dueño; las demás cuentas servicio no lo leen (1.4.0)
        registrar_evento("secret_denied", "fail", username=claims["sub"], role=claims.get("role"), clave=clave)
        return jsonify(error="Este secreto pertenece a otro módulo"), 403
    aes_key = get_aes_key()
    try:
        valor = decrypt(secret.valor_encriptado, secret.iv, secret.tag, aes_key)
    except (ValueError, KeyError):
        return jsonify(error="No se pudo descifrar el secreto"), 500
    registrar_evento("secret_read", "ok", username=claims["sub"], role=claims.get("role"), clave=clave)
    respuesta = jsonify(clave=clave, valor=valor)
    respuesta.headers["Cache-Control"] = "no-store"  # contrato: nunca en caché
    return respuesta

@app.put("/secrets/<clave>")
def rotar_secreto(clave):
    claims, err = check_auth(required_roles=["admin"])
    if err:
        # solo se audita si hay token válido (403); sin token (401) no sabemos quién es
        if err[1] == 403:
            registrar_evento("secret_rotation_denied", "fail", username=get_jwt().get("sub"),
                             role=get_jwt().get("role"), clave=clave[:100])
        return jsonify(error=err[0]), err[1]
    if not CLAVE_RE.match(clave):
        return jsonify(error="Clave no válida"), 400
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="El cuerpo debe ser un JSON con el campo valor"), 400
    valor = data.get("valor")
    if not (isinstance(valor, str) and valor):
        return jsonify(error="Falta el campo valor o está vacío"), 400
    secret = Secret.query.filter_by(clave=clave).first()
    if not secret:
        registrar_evento("secret_rotation_denied", "fail", username=claims["sub"],
                         role=claims.get("role"), clave=clave)
        return jsonify(error="No se encontró un secreto para esa clave"), 404
    # encrypt genera un nonce (iv) nuevo en cada llamada
    enc, iv, tag = encrypt(valor, get_aes_key())
    secret.valor_encriptado = enc
    secret.iv = iv
    secret.tag = tag
    db.session.commit()
    registrar_evento("secret_rotated", "ok", username=claims["sub"],
                     role=claims.get("role"), clave=clave)
    return jsonify(clave=clave, message="Secreto rotado"), 200


# ── Salud y errores ───────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return jsonify(status="ok", module="01-identidad")


@app.errorhandler(ConfigError)
def config_error(_e):
    return jsonify(error="Error de configuración del servidor"), 500


@app.errorhandler(HTTPException)
def http_error(e):
    return jsonify(error=e.description), e.code


@app.errorhandler(Exception)
def unexpected_error(_e):
    return jsonify(error="Error no esperado"), 500
