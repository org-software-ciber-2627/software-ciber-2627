import os
import secrets
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
import base64
from unittest.mock import patch


import jwt
 
SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)
 
# Antes de importar app: base de datos temporal y entorno limpio, para que ninguna variable
# del desarrollador siembre cuentas o cambie la caducidad durante las pruebas.
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(tempfile.gettempdir(), "identidad_tests.db").replace("\\", "/")
VARIABLES = (
    "JWT_SECRET_KEY", "AES_KEY", "JWT_EXPIRES_SECONDS", "ADMIN_PASSWORD", "SERVICE_PASSWORD",
    "SERVICE_PASSWORD_IDS", "SERVICE_PASSWORD_HONEYPOT", "SERVICE_PASSWORD_ESCANER",
    "SERVICE_PASSWORD_PENTESTING", "SERVICE_PASSWORD_SOAR", "SERVICE_PASSWORD_SIEM",
    "SECRET_DB_PASSWORD", "SECRET_API_KEY", "SECRET_JWT_SECRET", "SECRET_SIEM_DB_PASSWORD",
)
for _var in VARIABLES:
    os.environ.pop(_var, None)
# El hilo de reintentos al IDS no debe arrancar durante las pruebas: dispararía envíos a mitad de un test.
os.environ["IDS_REINTENTOS"] = "0"
 
import app as app_module  # noqa: E402
from app import Secret, User, app, db  # noqa: E402
from crypto import encrypt, decrypt  # noqa: E402

# El envío real al IDS, tal como lo define app.py (BaseTest lo sustituye por un mock en cada prueba).
_ENVIAR_AL_IDS_REAL = app_module._enviar_al_ids
 
USUARIO = {
    "username": "usuario.ejemplo",
    "email": "usuario.ejemplo@ciberurjc.local",
    "password": "contrasena-de-ejemplo",
}
 
 
class BaseTest(unittest.TestCase):
    def setUp(self):
        self.patcher = patch("app._enviar_al_ids")
        self.patcher.start()
        # Claves aleatorias generadas en cada prueba: no hay secretos escritos en el código.
        self.jwt_secret = secrets.token_hex(32)
        self.aes_key = os.urandom(32)
        app.config.update(TESTING=True, JWT_SECRET_KEY=self.jwt_secret, AES_KEY=self.aes_key)
        with app.app_context():
            db.drop_all()
            db.create_all()
        self.client = app.test_client()
 
    def tearDown(self):
        self.patcher.stop()
        with app.app_context():
            db.session.remove()
        for var in VARIABLES[3:]:  # cuentas y secretos sembrados desde el entorno
            os.environ.pop(var, None)
 
    def registrar(self, **cambios):
        return self.client.post("/auth/register", json={**USUARIO, **cambios})
 
    def login(self, **cuerpo):
        return self.client.post("/auth/login", json=cuerpo)
 
    def contar_usuarios(self):
        with app.app_context():
            return User.query.count()
 
    def decodificar(self, token):
        return jwt.decode(token, self.jwt_secret, algorithms=["HS256"])
 
    def crear_usuario(self, username, role):
        with app.app_context():
            user = User(username=username, email=f"{username}@ciberurjc.local", role=role)
            user.set_password(USUARIO["password"])
            db.session.add(user)
            db.session.commit()
 
    def token_de(self, username):
        r = self.login(username=username, password=USUARIO["password"])
        self.assertEqual(r.status_code, 200)
        return r.get_json()["token"]
 
    def con_token(self, token):
        return {"Authorization": f"Bearer {token}"}
 
 
class TestHealth(BaseTest):
    def test_health_responde_200(self):
        r = self.client.get("/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json(), {"status": "ok", "module": "01-identidad"})
 
 
class TestToken(BaseTest):  # AAA-19
    def test_1_jwt_hs256_con_claims_sub_role_iat_exp(self):
        token = self.registrar().get_json()["token"]
        self.assertEqual(jwt.get_unverified_header(token)["alg"], "HS256")
        claims = self.decodificar(token)
        for clave in ("sub", "role", "iat", "exp", "user_id"):
            self.assertIn(clave, claims)
        self.assertEqual(claims["sub"], USUARIO["username"])
        self.assertEqual(claims["role"], "analista")
 
    def test_2_caduca_a_los_30_minutos(self):
        claims = self.decodificar(self.registrar().get_json()["token"])
        self.assertEqual(claims["exp"] - claims["iat"], 30 * 60)
 
    def test_3_sin_clave_en_el_entorno_falla_con_500_pero_health_sigue_vivo(self):
        app.config["JWT_SECRET_KEY"] = None
        r = self.registrar()
        self.assertEqual(r.status_code, 500)
        self.assertEqual(self.contar_usuarios(), 0)  # no se crea usuario si no se puede emitir el token
        self.assertEqual(self.client.get("/health").status_code, 200)  # el CI sigue en verde
 
    def test_4_el_token_no_contiene_datos_sensibles(self):
        token = self.registrar().get_json()["token"]
        claims = self.decodificar(token)
        for prohibido in ("password", "password_hash", "email"):
            self.assertNotIn(prohibido, claims)
        self.assertNotIn(USUARIO["password"], token)
 
    def test_5_el_codigo_no_lleva_claves_ni_contrasenas_por_defecto(self):
        # Guarda para la Definition of Done: el repositorio es público.
        with open(os.path.join(SRC, "app.py"), encoding="utf-8") as f:
            codigo = f.read()
        for fragmento in ("Admin12", "Srv12", "Alice12", "change-me", "sk-prod", "supersecret_", "32-bytes-aes"):
            self.assertNotIn(fragmento, codigo)
 
 
class TestSinSecretosEnElRepositorio(unittest.TestCase):  # AAA-114: ningún valor llega al repositorio
    RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))

    def leer(self, nombre):
        ruta = os.path.join(self.RAIZ, nombre)
        if not os.path.exists(ruta):
            self.skipTest(f"{nombre} no está en esta copia del repositorio")
        with open(ruta, encoding="utf-8") as f:
            return f.read()

    def variables_sensibles(self):
        return {"JWT_SECRET_KEY", "AES_KEY"} | {c[3] for c in app_module.CUENTAS} | {s[1] for s in app_module.SECRETOS}

    def test_1_el_env_esta_ignorado_por_git(self):
        lineas = [l.strip() for l in self.leer(".gitignore").splitlines()]
        self.assertIn(".env", lineas)

    def test_2_env_example_documenta_todas_las_variables_y_sin_valor(self):
        valores = {}
        for linea in self.leer(".env.example").splitlines():
            linea = linea.strip()
            if linea and not linea.startswith("#") and "=" in linea:
                nombre, valor = linea.split("=", 1)
                valores[nombre.strip()] = valor.strip()
        for variable in self.variables_sensibles():
            with self.subTest(variable=variable):
                self.assertIn(variable, valores)
                self.assertEqual(valores[variable], "", "el ejemplo no debe llevar valores reales")

    def test_3_el_compose_solo_pasa_variables_sin_valores_escritos(self):
        compose = self.leer("docker-compose.yml")
        for variable in self.variables_sensibles():
            for linea in compose.splitlines():
                if linea.strip().startswith(variable + ":"):
                    with self.subTest(variable=variable):
                        valor = linea.split(":", 1)[1].strip()
                        self.assertTrue(valor.startswith("${") and valor.endswith("}"), linea.strip())

    def test_4_ningun_valor_sembrado_aparece_en_la_base_de_datos_en_claro(self):
        valores = {s[1]: secrets.token_hex(12) for s in app_module.SECRETOS}
        os.environ.update(valores)
        app.config["AES_KEY"] = os.urandom(32)
        try:
            with app.app_context():
                db.drop_all()
                db.create_all()
                app_module.seed()
                filas = Secret.query.all()
                self.assertEqual(len(filas), len(valores))
                for fila in filas:
                    guardado = fila.valor_encriptado + fila.iv + fila.tag
                    for valor in valores.values():
                        self.assertNotIn(valor, guardado)
        finally:
            for variable in valores:
                os.environ.pop(variable, None)


class TestRegistro(BaseTest):  # AAA-18
    def test_1_registro_valido_201_con_token_y_user_sin_password(self):
        r = self.registrar()
        self.assertEqual(r.status_code, 201)
        cuerpo = r.get_json()
        self.assertIn("token", cuerpo)
        self.assertEqual(cuerpo["user"]["username"], USUARIO["username"])
        self.assertEqual(cuerpo["user"]["email"], USUARIO["email"])
        self.assertEqual(cuerpo["user"]["role"], "analista")
        self.assertIsInstance(cuerpo["user"]["id"], int)
        self.assertNotIn("password", cuerpo["user"])
        self.assertNotIn(USUARIO["password"], r.get_data(as_text=True))
 
    def test_2_usuario_o_email_repetidos_409(self):
        self.assertEqual(self.registrar().status_code, 201)
        self.assertEqual(self.registrar(email="otro@ciberurjc.local").status_code, 409)  # mismo username
        self.assertEqual(self.registrar(username="otro.usuario").status_code, 409)  # mismo email
        self.assertEqual(self.contar_usuarios(), 1)
 
    def test_3_datos_invalidos_400_y_no_se_crea_cuenta(self):
        casos = [{"username": ""}, {"password": "corta"}, {"username": "ab"}, {"email": "no-es-un-email"}]
        for caso in casos:
            with self.subTest(caso=caso):
                self.assertEqual(self.registrar(**caso).status_code, 400)
        r = self.client.post("/auth/register", json={"username": "solo.usuario"})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/auth/register", data="no es json", content_type="text/plain")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.contar_usuarios(), 0)
 
    def test_4_password_guardada_con_hash_y_sal_nunca_en_claro(self):
        self.registrar()
        self.registrar(username="segundo.usuario", email="segundo@ciberurjc.local")
        with app.app_context():
            hashes = [u.password_hash for u in User.query.all()]
        self.assertEqual(len(hashes), 2)
        for h in hashes:
            self.assertNotEqual(h, USUARIO["password"])
            self.assertNotIn(USUARIO["password"], h)
        self.assertNotEqual(hashes[0], hashes[1])  # misma contraseña, hashes distintos: hay sal
 
 
class TestLogin(BaseTest):  # AAA-3
    def setUp(self):
        super().setUp()
        self.assertEqual(self.registrar().status_code, 201)
 
    def test_1_credenciales_correctas_200_con_token_y_user(self):
        r = self.login(username=USUARIO["username"], password=USUARIO["password"])
        self.assertEqual(r.status_code, 200)
        cuerpo = r.get_json()
        self.assertIn("token", cuerpo)
        self.assertEqual(cuerpo["user"]["username"], USUARIO["username"])
 
    def test_2_password_incorrecta_401_sin_token(self):
        r = self.login(username=USUARIO["username"], password="otra-contrasena")
        self.assertEqual(r.status_code, 401)
        self.assertIn("error", r.get_json())
        self.assertNotIn("token", r.get_json())
 
    def test_3_usuario_inexistente_401_con_el_mismo_mensaje(self):
        mala_pass = self.login(username=USUARIO["username"], password="otra-contrasena")
        no_existe = self.login(username="no.existe", password="otra-contrasena")
        self.assertEqual(no_existe.status_code, 401)
        self.assertEqual(mala_pass.get_json(), no_existe.get_json())
 
    def test_4_faltan_campos_400(self):
        self.assertEqual(self.login(username=USUARIO["username"]).status_code, 400)
        self.assertEqual(self.login(password=USUARIO["password"]).status_code, 400)
        self.assertEqual(self.login().status_code, 400)

class TestLoginRateLimit(BaseTest):  # AAA-67
    MAX_INTENTOS = 5
    IP_A = "192.0.2.10"
    IP_B = "192.0.2.11"

    def setUp(self):
        super().setUp()
        self.assertEqual(self.registrar().status_code, 201)

    def login_desde(self, username, password, ip):
        return self.client.post(
            "/auth/login",
            json={"username": username, "password": password},
            environ_base={"REMOTE_ADDR": ip},
        )

    def test_1_cuatro_fallos_devuelven_401(self):
        for _ in range(4):
            respuesta = self.login_desde(USUARIO["username"], "incorrecta", self.IP_A)
            self.assertEqual(respuesta.status_code, 401)

    def test_2_quinto_fallo_devuelve_429_con_retry_after(self):
        for _ in range(self.MAX_INTENTOS):
            respuesta = self.login_desde(USUARIO["username"], "incorrecta", self.IP_A)
        self.assertEqual(respuesta.status_code, 429)
        self.assertIn("Retry-After", respuesta.headers)
        self.assertGreater(int(respuesta.headers["Retry-After"]), 0)

    def test_3_usuario_inexistente_tambien_se_bloquea_en_el_quinto_fallo(self):
        for _ in range(self.MAX_INTENTOS):
            respuesta = self.login_desde("usuario.inexistente", "incorrecta", self.IP_A)
        self.assertEqual(respuesta.status_code, 429)
        self.assertIn("Retry-After", respuesta.headers)

    def test_4_contrasena_correcta_no_funciona_durante_el_bloqueo(self):
        for _ in range(self.MAX_INTENTOS):
            self.login_desde(USUARIO["username"], "incorrecta", self.IP_A)
        respuesta = self.login_desde(USUARIO["username"], USUARIO["password"], self.IP_A)
        self.assertEqual(respuesta.status_code, 429)
        self.assertNotIn("token", respuesta.get_json())

    def test_5_otra_ip_no_hereda_el_bloqueo(self):
        for _ in range(self.MAX_INTENTOS):
            self.login_desde(USUARIO["username"], "incorrecta", self.IP_A)
        respuesta = self.login_desde(USUARIO["username"], USUARIO["password"], self.IP_B)
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn("token", respuesta.get_json())

    def test_6_otro_usuario_no_hereda_el_bloqueo(self):
        self.crear_usuario("otro.usuario", "analista")
        for _ in range(self.MAX_INTENTOS):
            self.login_desde(USUARIO["username"], "incorrecta", self.IP_A)
        respuesta = self.login_desde("otro.usuario", USUARIO["password"], self.IP_A)
        self.assertEqual(respuesta.status_code, 200)

    def test_7_el_bloqueo_se_guarda_en_audit_log(self):
        for _ in range(self.MAX_INTENTOS):
            self.login_desde("usuario.inexistente", "incorrecta", self.IP_A)
        with app.app_context():
            evento = (
                app_module.AuditLog.query
                .filter_by(
                    event_type="limit_exceeded",
                    username="usuario.inexistente",
                )
                .first()
            )
            self.assertIsNotNone(evento)
            self.assertEqual(evento.source_ip, self.IP_A)

    def test_8_limit_exceeded_se_registra_una_sola_vez(self):
        for _ in range(self.MAX_INTENTOS + 3):
            respuesta = self.login_desde("usuario.inexistente","incorrecta",self.IP_A)
        self.assertEqual(respuesta.status_code, 429)
        with app.app_context():
            eventos = (app_module.AuditLog.query.filter_by(
                event_type="limit_exceeded",
                username="usuario.inexistente",
                source_ip=self.IP_A,
            )
            .count()
            )
            self.assertEqual(eventos, 1)

    def test_9_usuario_largo_tambien_se_bloquea(self):
        username = "u" * 60
        for _ in range(self.MAX_INTENTOS):
            respuesta = self.login_desde(username,"incorrecta",self.IP_A)
        self.assertEqual(respuesta.status_code, 429)
        self.assertIn("Retry-After", respuesta.headers)

 
class TestValidate(BaseTest):  # adelanta AAA-20
    def token_manual(self, username, exp_delta):
        """Token firmado con la clave de los tests, con los claims que genera Flask-JWT-Extended."""
        ahora = int(time.time())
        claims = {
            "sub": username, "role": "analista", "user_id": 1, "iat": ahora, "nbf": ahora,
            "exp": ahora + exp_delta, "jti": "prueba", "type": "access", "fresh": False,
        }
        return jwt.encode(claims, self.jwt_secret, algorithm="HS256")
 
    def validar(self, token=None):
        cabeceras = self.con_token(token) if token else {}
        return self.client.get("/auth/validate", headers=cabeceras)
 
    def test_1_token_valido_200_con_usuario_y_rol(self):
        token = self.registrar().get_json()["token"]
        r = self.validar(token)
        self.assertEqual(r.status_code, 200)
        cuerpo = r.get_json()
        self.assertIs(cuerpo["valid"], True)
        self.assertIsInstance(cuerpo["user_id"], int)
        self.assertEqual(cuerpo["username"], USUARIO["username"])
        self.assertEqual(cuerpo["role"], "analista")
 
    def test_2_sin_token_401(self):
        r = self.validar()
        self.assertEqual(r.status_code, 401)
        self.assertIs(r.get_json()["valid"], False)
        self.assertIn("error", r.get_json())
 
    def test_3_token_manipulado_401(self):
        token = self.registrar().get_json()["token"]
        r = self.validar(token[:-3] + "abc")
        self.assertEqual(r.status_code, 401)
        self.assertIs(r.get_json()["valid"], False)
 
    def test_4_token_caducado_401(self):
        r = self.validar(self.token_manual(USUARIO["username"], exp_delta=-60))
        self.assertEqual(r.status_code, 401)
 
    def test_5_token_firmado_con_otra_clave_401(self):
        otro = jwt.encode(
            {"sub": "intruso", "role": "servicio", "iat": int(time.time()), "exp": int(time.time()) + 600,
             "jti": "x", "type": "access", "fresh": False},
            secrets.token_hex(32), algorithm="HS256",
        )
        self.assertEqual(self.validar(otro).status_code, 401)
    
    def test_6_cabecera_mal_formada_sin_bearer_retorna_401(self):
        token = self.registrar().get_json()["token"]
        r = self.client.get("/auth/validate", headers={"Authorization": token})
        self.assertEqual(r.status_code, 401)
        self.assertIs(r.get_json()["valid"], False)

    def test_7_token_revocado_via_logout_retorna_401(self):
        token = self.registrar().get_json()["token"]
        self.client.post("/auth/logout", headers=self.con_token(token))
        r = self.client.get("/auth/validate", headers=self.con_token(token))
        self.assertEqual(r.status_code, 401)
        self.assertIs(r.get_json()["valid"], False)

 
 
class TestSecretos(BaseTest):  # adelanta AAA-15/16
    VALOR = "valor-de-prueba-del-secreto"
 
    def setUp(self):
        super().setUp()
        enc, iv, tag = encrypt(self.VALOR, self.aes_key)
        with app.app_context():
            db.session.add(Secret(clave="api_key", valor_encriptado=enc, iv=iv, tag=tag, dueno="cuenta.servicio"))
            db.session.commit()
        self.crear_usuario("cuenta.servicio", "servicio")
        self.crear_usuario("cuenta.admin", "admin")
        self.crear_usuario("cuenta.analista", "analista")
 
    def leer(self, clave="api_key", token=None):
        cabeceras = self.con_token(token) if token else {}
        return self.client.get(f"/secrets/{clave}", headers=cabeceras)
 
    def test_1_servicio_lee_el_secreto_descifrado_y_sin_cache(self):
        r = self.leer(token=self.token_de("cuenta.servicio"))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json(), {"clave": "api_key", "valor": self.VALOR})
        self.assertEqual(r.headers.get("Cache-Control"), "no-store")
 
    def test_2_sin_token_401(self):
        self.assertEqual(self.leer().status_code, 401)
 
    def test_3_otros_roles_403_incluido_admin(self):
        for usuario in ("cuenta.analista", "cuenta.admin"):
            with self.subTest(usuario=usuario):
                self.assertEqual(self.leer(token=self.token_de(usuario)).status_code, 403)
 
    def test_4_clave_inexistente_404_y_clave_invalida_400(self):
        token = self.token_de("cuenta.servicio")
        self.assertEqual(self.leer("no_existe", token).status_code, 404)
        self.assertEqual(self.leer("a$b", token).status_code, 400)
 
    def test_5_el_valor_se_guarda_cifrado_en_la_base_de_datos(self):
        with app.app_context():
            guardado = Secret.query.filter_by(clave="api_key").first()
            texto_guardado = guardado.valor_encriptado + guardado.iv + guardado.tag
        self.assertNotIn(self.VALOR, texto_guardado)
 
    def test_6_sin_aes_key_500_sin_filtrar_nada(self):
        token = self.token_de("cuenta.servicio")
        app.config["AES_KEY"] = None
        r = self.leer(token=token)
        self.assertEqual(r.status_code, 500)
        self.assertNotIn(self.VALOR, r.get_data(as_text=True))
 
 
class TestCuentasPrecargadas(BaseTest):
    def sembrar(self):
        with app.app_context():
            app_module.seed()
 
    def test_con_variables_de_entorno_se_crean_admin_y_servicio(self):
        admin_pass, servicio_pass = secrets.token_hex(8), secrets.token_hex(8)
        os.environ["ADMIN_PASSWORD"] = admin_pass
        os.environ["SERVICE_PASSWORD"] = servicio_pass
        self.sembrar()
        r = self.login(username="admin", password=admin_pass)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["user"]["role"], "admin")
        r = self.login(username="servicio", password=servicio_pass)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["user"]["role"], "servicio")
 
    def test_sin_variables_no_se_crea_ninguna_cuenta(self):
        self.sembrar()
        self.assertEqual(self.contar_usuarios(), 0)
        self.assertEqual(self.login(username="admin", password="lo-que-sea").status_code, 401)
 
    def test_cada_cuenta_svc_se_crea_solo_con_su_variable_y_con_rol_servicio(self):  # AAA-113
        cuentas = {"svc-ids": "SERVICE_PASSWORD_IDS", "svc-honeypot": "SERVICE_PASSWORD_HONEYPOT",
                   "svc-escaner": "SERVICE_PASSWORD_ESCANER", "svc-pentesting": "SERVICE_PASSWORD_PENTESTING",
                   "svc-soar": "SERVICE_PASSWORD_SOAR", "svc-siem": "SERVICE_PASSWORD_SIEM"}
        claves = {}
        for usuario, variable in cuentas.items():
            claves[usuario] = secrets.token_hex(8)
            os.environ[variable] = claves[usuario]
        self.sembrar()
        self.assertEqual(self.contar_usuarios(), len(cuentas))
        for usuario, clave in claves.items():
            r = self.login(username=usuario, password=clave)
            self.assertEqual(r.status_code, 200, usuario)
            self.assertEqual(r.get_json()["user"]["role"], "servicio", usuario)

    def test_una_cuenta_svc_no_se_crea_si_falta_su_variable(self):  # AAA-113
        os.environ["SERVICE_PASSWORD_IDS"] = secrets.token_hex(8)
        self.sembrar()
        self.assertEqual(self.contar_usuarios(), 1)
        self.assertEqual(self.login(username="svc-soar", password="lo-que-sea").status_code, 401)

    def test_las_cuentas_svc_no_aceptan_la_contrasena_de_otra(self):  # AAA-113
        os.environ["SERVICE_PASSWORD_IDS"] = secrets.token_hex(8)
        os.environ["SERVICE_PASSWORD_SOAR"] = secrets.token_hex(8)
        self.sembrar()
        r = self.login(username="svc-ids", password=os.environ["SERVICE_PASSWORD_SOAR"])
        self.assertEqual(r.status_code, 401)

    def test_no_se_puede_registrar_un_usuario_reservado(self):  # AAA-113
        for nombre in ("admin", "servicio", "svc-ids", "SVC-SIEM"):
            r = self.client.post("/auth/register", json={
                "username": nombre, "email": f"{secrets.token_hex(4)}@example.com",
                "password": secrets.token_hex(8)})
            self.assertEqual(r.status_code, 409, nombre)
        r = self.client.post("/auth/register", json={
            "username": "otro", "email": "svc-ids@ciberurjc.local", "password": secrets.token_hex(8)})
        self.assertEqual(r.status_code, 409)
        self.assertEqual(self.contar_usuarios(), 0)

    def test_siem_db_password_se_siembra_con_dueno_svc_siem(self):  # contrato 1.4.0
        valor = secrets.token_hex(8)
        os.environ["SECRET_SIEM_DB_PASSWORD"] = valor
        os.environ["SECRET_API_KEY"] = secrets.token_hex(8)
        self.sembrar()
        with app.app_context():
            guardado = Secret.query.filter_by(clave="siem_db_password").first()
            self.assertIsNotNone(guardado)
            self.assertEqual(guardado.dueno, "svc-siem")
            self.assertNotIn(valor, guardado.valor_encriptado)
            self.assertEqual(Secret.query.filter_by(clave="api_key").first().dueno, "servicio")

    def test_todos_los_secretos_sembrados_tienen_dueno_y_es_una_cuenta_sembrada(self):  # contrato 1.4.0
        cuentas = {c[0] for c in app_module.CUENTAS}
        for clave, _variable, dueno in app_module.SECRETOS:
            self.assertIn(dueno, cuentas, clave)

    def test_los_secretos_de_demostracion_solo_salen_del_entorno_y_van_cifrados(self):
        valor = secrets.token_hex(8)
        os.environ["SECRET_API_KEY"] = valor
        self.sembrar()
        with app.app_context():
            guardado = Secret.query.filter_by(clave="api_key").first()
            self.assertIsNotNone(guardado)
            self.assertNotIn(valor, guardado.valor_encriptado)
            self.assertEqual(Secret.query.count(), 1)  # solo el definido por entorno

    
class TestSecretosPorModulo(BaseTest):  # contrato 1.4.0: cada cuenta solo lee los secretos de su módulo
    def setUp(self):
        super().setUp()
        self.claves = {"svc-siem": secrets.token_hex(8), "svc-ids": secrets.token_hex(8)}
        os.environ["SERVICE_PASSWORD_SIEM"] = self.claves["svc-siem"]
        os.environ["SERVICE_PASSWORD_IDS"] = self.claves["svc-ids"]
        self.valor = secrets.token_hex(12)
        os.environ["SECRET_SIEM_DB_PASSWORD"] = self.valor
        with app.app_context():
            app_module.seed()

    def leer(self, usuario, clave="siem_db_password"):
        token = self.login(username=usuario, password=self.claves[usuario]).get_json()["token"]
        return self.client.get(f"/secrets/{clave}", headers=self.con_token(token))

    def test_1_el_dueno_lee_su_secreto(self):
        r = self.leer("svc-siem")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["valor"], self.valor)

    def test_2_otra_cuenta_servicio_recibe_403_sin_el_valor(self):
        r = self.leer("svc-ids")
        self.assertEqual(r.status_code, 403)
        self.assertIn("error", r.get_json())
        self.assertNotIn(self.valor, r.get_data(as_text=True))

    def test_3_el_403_por_modulo_se_registra_como_secret_denied(self):
        self.leer("svc-ids")
        with app.app_context():
            ultimo = app_module.AuditLog.query.order_by(app_module.AuditLog.id.desc()).first()
            self.assertEqual(ultimo.event_type, "secret_denied")
            self.assertEqual(ultimo.username, "svc-ids")
            self.assertEqual(ultimo.clave, "siem_db_password")

    def test_4_un_secreto_sin_dueno_no_lo_lee_nadie(self):
        enc, iv, tag = encrypt("sin-dueno", self.aes_key)
        with app.app_context():
            db.session.add(Secret(clave="huerfano", valor_encriptado=enc, iv=iv, tag=tag))
            db.session.commit()
        for usuario in self.claves:
            with self.subTest(usuario=usuario):
                self.assertEqual(self.leer(usuario, "huerfano").status_code, 403)

    def test_5_una_base_anterior_recibe_el_dueno_al_sembrar(self):
        with app.app_context():
            Secret.query.filter_by(clave="siem_db_password").first().dueno = None
            db.session.commit()
            app_module.seed()
        self.assertEqual(self.leer("svc-siem").status_code, 200)


class TestRotacion(BaseTest):  # AAA-119: PUT /secrets/{clave} (contrato 1.5.0)
    VIEJO = "valor-antiguo-del-secreto"
    NUEVO = "valor-nuevo-del-secreto"

    def setUp(self):
        super().setUp()
        enc, iv, tag = encrypt(self.VIEJO, self.aes_key)
        with app.app_context():
            db.session.add(Secret(clave="siem_db_password", valor_encriptado=enc, iv=iv, tag=tag, dueno="svc-siem"))
            db.session.commit()
        self.crear_usuario("cuenta.admin", "admin")
        self.crear_usuario("svc-siem", "servicio")
        self.crear_usuario("cuenta.analista", "analista")

    def rotar(self, clave="siem_db_password", cuerpo=None, usuario=None):
        """PUT /secrets/{clave}. Sin usuario, la petición va sin token."""
        cabeceras = self.con_token(self.token_de(usuario)) if usuario else {}
        return self.client.put(f"/secrets/{clave}", json=cuerpo, headers=cabeceras)

    def leer_como_siem(self):
        """GET /secrets/siem_db_password con la cuenta dueña, para ver qué valor hay guardado."""
        return self.client.get("/secrets/siem_db_password", headers=self.con_token(self.token_de("svc-siem")))

    def ultimo_evento(self):
        with app.app_context():
            return app_module.AuditLog.query.order_by(app_module.AuditLog.id.desc()).first()

    def test_1_el_admin_rota_y_no_recibe_el_valor(self):
        r = self.rotar(cuerpo={"valor": self.NUEVO}, usuario="cuenta.admin")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json(), {"clave": "siem_db_password", "message": "Secreto rotado"})
        self.assertNotIn(self.NUEVO, r.get_data(as_text=True))

    def test_2_tras_rotar_el_dueno_lee_el_valor_nuevo(self):
        self.rotar(cuerpo={"valor": self.NUEVO}, usuario="cuenta.admin")
        r = self.leer_como_siem()
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["valor"], self.NUEVO)

    def test_3_rotar_usa_un_iv_nuevo_y_no_cambia_el_dueno(self):
        with app.app_context():
            iv_antes = Secret.query.filter_by(clave="siem_db_password").first().iv
        self.rotar(cuerpo={"valor": self.NUEVO}, usuario="cuenta.admin")
        with app.app_context():
            fila = Secret.query.filter_by(clave="siem_db_password").first()
            self.assertNotEqual(fila.iv, iv_antes)
            self.assertEqual(fila.dueno, "svc-siem")
            self.assertNotIn(self.NUEVO, fila.valor_encriptado) 

    def test_4_sin_token_401_y_el_secreto_no_cambia(self):
        r = self.rotar(cuerpo={"valor": self.NUEVO})
        self.assertEqual(r.status_code, 401)
        self.assertIn("error", r.get_json())
        self.assertEqual(self.leer_como_siem().get_json()["valor"], self.VIEJO)

    def test_5_analista_y_servicio_reciben_403_y_el_secreto_no_cambia(self):
        for usuario in ("cuenta.analista", "svc-siem"):
            with self.subTest(usuario=usuario):
                r = self.rotar(cuerpo={"valor": self.NUEVO}, usuario=usuario)
                self.assertEqual(r.status_code, 403)
        self.assertEqual(self.leer_como_siem().get_json()["valor"], self.VIEJO)

    def test_6_clave_inexistente_404_y_no_crea_el_secreto(self):
        r = self.rotar(clave="no_existe", cuerpo={"valor": self.NUEVO}, usuario="cuenta.admin")
        self.assertEqual(r.status_code, 404)
        with app.app_context():
            self.assertIsNone(Secret.query.filter_by(clave="no_existe").first())

    def test_7_cuerpo_o_clave_no_validos_400(self):
        casos = [
            ("siem_db_password", {}),                 
            ("siem_db_password", {"valor": ""}),      
            ("siem_db_password", {"valor": 123}),     
            ("a$b", {"valor": self.NUEVO}),           
        ]
        for clave, cuerpo in casos:
            with self.subTest(clave=clave, cuerpo=cuerpo):
                self.assertEqual(self.rotar(clave=clave, cuerpo=cuerpo, usuario="cuenta.admin").status_code, 400)
        token = self.token_de("cuenta.admin")
        r = self.client.put("/secrets/siem_db_password", data="no es json",
                            content_type="text/plain", headers=self.con_token(token))
        self.assertEqual(r.status_code, 400) 
        self.assertEqual(self.leer_como_siem().get_json()["valor"], self.VIEJO)

    def test_8_la_rotacion_se_audita_como_secret_rotated_sin_el_valor(self):
        self.rotar(cuerpo={"valor": self.NUEVO}, usuario="cuenta.admin")
        evento = self.ultimo_evento()
        self.assertEqual(evento.event_type, "secret_rotated")
        self.assertEqual(evento.result, "ok")
        self.assertEqual(evento.username, "cuenta.admin")
        self.assertEqual(evento.clave, "siem_db_password")
        self.assertNotIn(self.NUEVO, str(evento.to_dict()))
        self.assertNotIn(self.NUEVO, app_module._format_raw_line(evento))

    def test_9_el_403_y_el_404_se_auditan_como_secret_rotation_denied(self):
        self.rotar(cuerpo={"valor": self.NUEVO}, usuario="cuenta.analista")
        evento = self.ultimo_evento()
        self.assertEqual((evento.event_type, evento.username), ("secret_rotation_denied", "cuenta.analista"))
        self.rotar(clave="no_existe", cuerpo={"valor": self.NUEVO}, usuario="cuenta.admin")
        evento = self.ultimo_evento()
        self.assertEqual((evento.event_type, evento.username, evento.clave),
                         ("secret_rotation_denied", "cuenta.admin", "no_existe"))

    def test_10_el_401_no_se_audita(self):
        self.rotar(cuerpo={"valor": self.NUEVO})
        with app.app_context():
            self.assertEqual(app_module.AuditLog.query.filter(
                app_module.AuditLog.event_type.like("secret_rotat%")).count(), 0)


class TestPersistenciaYResiembra(BaseTest):  # AAA-106: con volumen, el .env manda en cada arranque
    def sembrar(self):
        with app.app_context():
            app_module.seed()

    def token(self, usuario, clave):
        return self.login(username=usuario, password=clave).get_json()["token"]

    def test_1_si_cambia_la_contrasena_en_el_entorno_la_cuenta_se_actualiza(self):
        antigua, nueva = secrets.token_hex(8), secrets.token_hex(8)
        os.environ["SERVICE_PASSWORD_IDS"] = antigua
        self.sembrar()
        os.environ["SERVICE_PASSWORD_IDS"] = nueva
        self.sembrar()
        self.assertEqual(self.login(username="svc-ids", password=nueva).status_code, 200)
        self.assertEqual(self.login(username="svc-ids", password=antigua).status_code, 401)
        self.assertEqual(self.contar_usuarios(), 1)

    def test_2_con_la_misma_contrasena_no_se_reescribe_el_hash(self):
        os.environ["SERVICE_PASSWORD_IDS"] = secrets.token_hex(8)
        self.sembrar()
        with app.app_context():
            antes = User.query.filter_by(username="svc-ids").first().password_hash
        self.sembrar()
        with app.app_context():
            self.assertEqual(User.query.filter_by(username="svc-ids").first().password_hash, antes)

    def test_3_quitar_la_variable_no_borra_la_cuenta(self):
        clave = secrets.token_hex(8)
        os.environ["SERVICE_PASSWORD_IDS"] = clave
        self.sembrar()
        os.environ.pop("SERVICE_PASSWORD_IDS")
        self.sembrar()
        self.assertEqual(self.login(username="svc-ids", password=clave).status_code, 200)

    def test_4_una_cuenta_sembrada_recupera_su_rol(self):
        os.environ["SERVICE_PASSWORD_IDS"] = secrets.token_hex(8)
        self.sembrar()
        with app.app_context():
            User.query.filter_by(username="svc-ids").first().role = "admin"
            db.session.commit()
        self.sembrar()
        with app.app_context():
            self.assertEqual(User.query.filter_by(username="svc-ids").first().role, "servicio")

    def test_5_si_cambia_el_valor_de_un_secreto_se_sirve_el_nuevo(self):
        clave = secrets.token_hex(8)
        os.environ["SERVICE_PASSWORD_SIEM"] = clave
        os.environ["SECRET_SIEM_DB_PASSWORD"] = "valor-antiguo"
        self.sembrar()
        os.environ["SECRET_SIEM_DB_PASSWORD"] = "valor-nuevo"
        self.sembrar()
        r = self.client.get("/secrets/siem_db_password", headers=self.con_token(self.token("svc-siem", clave)))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["valor"], "valor-nuevo")
        with app.app_context():
            self.assertEqual(Secret.query.filter_by(clave="siem_db_password").count(), 1)

    def test_6_si_rota_la_aes_key_el_secreto_se_vuelve_a_cifrar_con_la_nueva(self):
        clave = secrets.token_hex(8)
        os.environ["SERVICE_PASSWORD_SIEM"] = clave
        os.environ["SECRET_SIEM_DB_PASSWORD"] = "valor-del-siem"
        self.sembrar()
        app.config["AES_KEY"] = os.urandom(32)
        self.sembrar()
        r = self.client.get("/secrets/siem_db_password", headers=self.con_token(self.token("svc-siem", clave)))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["valor"], "valor-del-siem")

    def test_7_el_compose_guarda_la_base_de_datos_en_un_volumen(self):
        ruta = os.path.join(os.path.dirname(__file__), "..", "..", "..", "docker-compose.yml")
        if not os.path.exists(ruta):
            self.skipTest("docker-compose.yml no está en esta copia del repositorio")
        with open(ruta, encoding="utf-8") as f:
            compose = f.read()
        bloque = compose.split("\n  identidad:", 1)[1].split("\n  ids:", 1)[0]
        self.assertIn('DATABASE_URL: "sqlite:////data/identidad.db"', bloque)
        self.assertIn("- identidad-data:/data", bloque)
        self.assertIn("\n  identidad-data:", compose.split("\nvolumes:", 1)[1])


class TestLogout(BaseTest):  # AAA-62
    def setUp(self):
        super().setUp()
        self.crear_usuario("servicio.test", "servicio")
        self.headers1 = self.con_token(self.token_de("servicio.test"))
        self.headers2 = self.con_token(self.token_de("servicio.test"))  # segunda sesión

    def test_1_sin_token_da_401_con_error_y_sin_msg(self):
        r = self.client.post("/auth/logout")
        self.assertEqual(r.status_code, 401)
        self.assertIn("error", r.get_json())
        self.assertNotIn("msg", r.get_json())

    def test_2_logout_ok_con_el_mensaje_del_contrato(self):
        r = self.client.post("/auth/logout", headers=self.headers1)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["message"], "Token revocado")

    def test_3_token_revocado_da_401_en_validate_secrets_y_logout(self):
        self.client.post("/auth/logout", headers=self.headers1)
        respuestas = (
            self.client.get("/auth/validate", headers=self.headers1),
            self.client.get("/secrets/api_key", headers=self.headers1),
            self.client.post("/auth/logout", headers=self.headers1),
        )
        for r in respuestas:
            with self.subTest(url=r.request.path):
                self.assertEqual(r.status_code, 401)
                self.assertIn("error", r.get_json())
                self.assertNotIn("msg", r.get_json())

    def test_4_el_logout_solo_revoca_ese_token(self):
        self.client.post("/auth/logout", headers=self.headers1)
        r = self.client.get("/auth/validate", headers=self.headers2)
        self.assertEqual(r.status_code, 200)
        self.assertIs(r.get_json()["valid"], True)

    def token_manual(self, exp_delta=600, clave=None):
        ahora = int(time.time())
        claims = {
            "sub": "servicio.test", "role": "servicio", "user_id": 1, "iat": ahora, "nbf": ahora,
            "exp": ahora + exp_delta, "jti": secrets.token_hex(8), "type": "access", "fresh": False,
        }
        return jwt.encode(claims, clave or self.jwt_secret, algorithm="HS256")

    def test_5_token_manipulado_da_401(self):
        token = self.headers1["Authorization"].split(" ", 1)[1]
        r = self.client.post("/auth/logout", headers=self.con_token(token[:-3] + "abc"))
        self.assertEqual(r.status_code, 401)
        self.assertIn("error", r.get_json())

    def test_6_token_caducado_da_401(self):
        r = self.client.post("/auth/logout", headers=self.con_token(self.token_manual(exp_delta=-60)))
        self.assertEqual(r.status_code, 401)

    def test_7_token_firmado_con_otra_clave_da_401(self):
        r = self.client.post("/auth/logout", headers=self.con_token(self.token_manual(clave=secrets.token_hex(32))))
        self.assertEqual(r.status_code, 401)

    def test_8_cabecera_sin_bearer_da_401(self):
        token = self.headers1["Authorization"].split(" ", 1)[1]
        r = self.client.post("/auth/logout", headers={"Authorization": token})
        self.assertEqual(r.status_code, 401)

    def test_9_tras_el_logout_se_puede_iniciar_sesion_de_nuevo(self):
        self.client.post("/auth/logout", headers=self.headers1)
        nuevo = self.con_token(self.token_de("servicio.test"))
        self.assertEqual(self.client.get("/auth/validate", headers=nuevo).status_code, 200)

    def test_10_el_jti_se_guarda_una_sola_vez_en_la_lista_de_revocados(self):
        token = self.headers1["Authorization"].split(" ", 1)[1]
        jti = self.decodificar(token)["jti"]
        with app.app_context():
            self.assertEqual(app_module.TokenBlocklist.query.count(), 0)
        self.client.post("/auth/logout", headers=self.headers1)
        self.client.post("/auth/logout", headers=self.headers1)  # segundo intento
        with app.app_context():
            self.assertEqual(app_module.TokenBlocklist.query.filter_by(jti=jti).count(), 1)
            self.assertEqual(app_module.TokenBlocklist.query.count(), 1)

    def test_11_el_logout_funciona_con_cualquier_rol(self):
        for rol in ("analista", "admin"):
            with self.subTest(rol=rol):
                self.crear_usuario(f"cuenta.{rol}", rol)
                r = self.client.post("/auth/logout", headers=self.con_token(self.token_de(f"cuenta.{rol}")))
                self.assertEqual(r.status_code, 200)

class TestCors(BaseTest):
    ORIGEN_PERMITIDO = "http://localhost:8007"
    ORIGEN_NO_PERMITIDO = "http://localhost:9999"

    def comprobar_preflight(self, ruta, origen):
        return self.client.options(
            ruta,
            headers={
                "Origin": origen,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )

    def test_1_login_permite_origen_configurado(self):
        response = self.comprobar_preflight("/auth/login",self.ORIGEN_PERMITIDO)
        self.assertEqual(response.headers.get("Access-Control-Allow-Origin"),self.ORIGEN_PERMITIDO)

    def test_2_register_permite_origen_configurado(self):
        response = self.comprobar_preflight("/auth/register",self.ORIGEN_PERMITIDO)
        self.assertEqual(response.headers.get("Access-Control-Allow-Origin"),self.ORIGEN_PERMITIDO)

    def test_3_login_rechaza_origen_no_configurado(self):
        response = self.comprobar_preflight("/auth/login",self.ORIGEN_NO_PERMITIDO)
        self.assertIsNone(response.headers.get("Access-Control-Allow-Origin"))

    def test_4_register_rechaza_origen_no_configurado(self):
        response = self.comprobar_preflight("/auth/register",self.ORIGEN_NO_PERMITIDO)
        self.assertIsNone(response.headers.get("Access-Control-Allow-Origin"))

    def test_5_health_no_expone_cabecera_cors(self):
        response = self.client.get("/health",headers={"Origin": self.ORIGEN_PERMITIDO})
        self.assertIsNone(response.headers.get("Access-Control-Allow-Origin"))

    def test_6_secrets_no_expone_cabecera_cors(self):
        response = self.client.get("/secrets/api_key",headers={"Origin": self.ORIGEN_PERMITIDO})
        self.assertIsNone(response.headers.get("Access-Control-Allow-Origin"))

    def test_7_validate_y_logout_permiten_origen_configurado_con_cabecera_authorization(self):
        for ruta, metodo in (("/auth/validate", "GET"), ("/auth/logout", "POST")):
            with self.subTest(ruta=ruta):
                response = self.client.options(ruta, headers={
                    "Origin": self.ORIGEN_PERMITIDO,
                    "Access-Control-Request-Method": metodo,
                    "Access-Control-Request-Headers": "Authorization",
                })
                self.assertEqual(response.headers.get("Access-Control-Allow-Origin"), self.ORIGEN_PERMITIDO)
                self.assertIn("authorization", response.headers.get("Access-Control-Allow-Headers", "").lower())

    def test_8_validate_y_logout_rechazan_origen_no_configurado(self):
        for ruta in ("/auth/validate", "/auth/logout"):
            with self.subTest(ruta=ruta):
                response = self.comprobar_preflight(ruta, self.ORIGEN_NO_PERMITIDO)
                self.assertIsNone(response.headers.get("Access-Control-Allow-Origin"))

    def test_9_la_respuesta_real_de_validate_lleva_la_cabecera_cors(self):
        token = self.registrar().get_json()["token"]
        r = self.client.get("/auth/validate", headers={**self.con_token(token), "Origin": self.ORIGEN_PERMITIDO})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), self.ORIGEN_PERMITIDO)


class TestMinimoPrivilegio(BaseTest):  # AAA-25
    VALOR = "valor-de-prueba-del-secreto"

    def setUp(self):
        super().setUp()
        enc, iv, tag = encrypt(self.VALOR, self.aes_key)
        with app.app_context():
            db.session.add(Secret(clave="api_key", valor_encriptado=enc, iv=iv, tag=tag, dueno="cuenta.servicio"))
            db.session.commit()
        for nombre, rol in (("cuenta.servicio", "servicio"), ("cuenta.admin", "admin"), ("cuenta.analista", "analista")):
            self.crear_usuario(nombre, rol)

    def get(self, ruta, usuario=None):
        cabeceras = self.con_token(self.token_de(usuario)) if usuario else {}
        return self.client.get(ruta, headers=cabeceras)

    def test_1_el_admin_no_lee_secretos(self):
        r = self.get("/secrets/api_key", "cuenta.admin")
        self.assertEqual(r.status_code, 403)
        self.assertNotIn("valor", r.get_json())
        self.assertNotIn(self.VALOR, r.get_data(as_text=True))

    def test_2_el_analista_no_lee_secretos(self):
        r = self.get("/secrets/api_key", "cuenta.analista")
        self.assertEqual(r.status_code, 403)
        self.assertNotIn(self.VALOR, r.get_data(as_text=True))

    def test_3_solo_el_servicio_lee_secretos(self):
        r = self.get("/secrets/api_key", "cuenta.servicio")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["valor"], self.VALOR)

    def test_4_el_acceso_denegado_queda_auditado_sin_el_valor(self):
        self.get("/secrets/api_key", "cuenta.admin")
        with app.app_context():
            evento = app_module.AuditLog.query.filter_by(event_type="secret_denied").first()
            self.assertIsNotNone(evento)
            self.assertEqual(evento.username, "cuenta.admin")
            self.assertEqual(evento.role, "admin")
            self.assertEqual(evento.clave, "api_key")
            self.assertNotIn(self.VALOR, str(evento.to_dict()))

    def test_6_el_registro_no_permite_elegirse_el_rol(self):
        r = self.registrar(role="admin")
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.get_json()["user"]["role"], "analista")
        token = r.get_json()["token"]
        self.assertEqual(self.decodificar(token)["role"], "analista")
        self.assertEqual(self.client.get("/secrets/api_key", headers=self.con_token(token)).status_code, 403)

    def test_7_la_lectura_de_un_secreto_se_audita_con_el_nombre_pero_nunca_el_valor(self):
        self.assertEqual(self.get("/secrets/api_key", "cuenta.servicio").status_code, 200)
        with app.app_context():
            evento = app_module.AuditLog.query.filter_by(event_type="secret_read").first()
            self.assertIsNotNone(evento)
            self.assertEqual(evento.username, "cuenta.servicio")
            self.assertEqual(evento.clave, "api_key")
            self.assertNotIn(self.VALOR, str(evento.to_dict()))
            self.assertNotIn(self.VALOR, app_module._format_raw_line(evento))

    def test_8_ya_no_hay_endpoints_de_consulta_de_auditoria(self):
        for ruta in ("/logs", "/audit"):
            with self.subTest(ruta=ruta):
                self.assertEqual(self.get(ruta, "cuenta.admin").status_code, 404)


class TestAlmacenamientoCifrado(BaseTest):  # AAA-75
    VALOR = "valor-de-prueba-del-secreto"

    def guardar(self, clave="api_key", valor=None):
        enc, iv, tag = encrypt(valor or self.VALOR, self.aes_key)
        with app.app_context():
            db.session.add(Secret(clave=clave, valor_encriptado=enc, iv=iv, tag=tag, dueno="cuenta.servicio"))
            db.session.commit()
        return enc, iv, tag

    def leer_como_servicio(self, clave="api_key"):
        self.crear_usuario("cuenta.servicio", "servicio")
        return self.client.get(f"/secrets/{clave}", headers=self.con_token(self.token_de("cuenta.servicio")))

    def test_1_cifrar_y_descifrar_devuelve_el_valor_original(self):
        for valor in (self.VALOR, "ñandú-contraseña-€", "x" * 500):
            enc, iv, tag = encrypt(valor, self.aes_key)
            self.assertEqual(decrypt(enc, iv, tag, self.aes_key), valor)

    def test_2_el_mismo_valor_cifrado_dos_veces_da_resultados_distintos(self):
        a = encrypt(self.VALOR, self.aes_key)
        b = encrypt(self.VALOR, self.aes_key)
        self.assertNotEqual(a[1], b[1])  # iv distinto
        self.assertNotEqual(a[0], b[0])  # texto cifrado distinto

    def test_3_el_valor_no_esta_en_claro_en_la_base_de_datos(self):
        self.guardar()
        ruta = os.path.join(tempfile.gettempdir(), "identidad_tests.db")
        with open(ruta, "rb") as f:
            contenido = f.read()
        self.assertNotIn(self.VALOR.encode(), contenido)
        with app.app_context():
            fila = Secret.query.filter_by(clave="api_key").first()
            self.assertNotIn(self.VALOR, f"{fila.valor_encriptado}{fila.iv}{fila.tag}")

    def test_4_con_otra_clave_no_se_puede_descifrar(self):
        enc, iv, tag = encrypt(self.VALOR, self.aes_key)
        with self.assertRaises(ValueError):
            decrypt(enc, iv, tag, os.urandom(32))

    def test_5_si_alguien_modifica_el_dato_cifrado_el_endpoint_da_500_sin_filtrar_nada(self):
        enc, iv, tag = self.guardar()
        crudo = bytearray(base64.b64decode(enc))
        crudo[0] ^= 1
        with app.app_context():
            fila = Secret.query.filter_by(clave="api_key").first()
            fila.valor_encriptado = base64.b64encode(bytes(crudo)).decode()
            db.session.commit()
        r = self.leer_como_servicio()
        self.assertEqual(r.status_code, 500)
        self.assertNotIn(self.VALOR, r.get_data(as_text=True))

    def test_6_los_secretos_sembrados_desde_el_entorno_se_leen_descifrados(self):
        valor = secrets.token_hex(8)
        os.environ["SECRET_API_KEY"] = valor
        clave_servicio = secrets.token_hex(8)
        os.environ["SERVICE_PASSWORD"] = clave_servicio  # api_key es de la cuenta "servicio" (1.4.0)
        with app.app_context():
            app_module.seed()
        token = self.login(username="servicio", password=clave_servicio).get_json()["token"]
        r = self.client.get("/secrets/api_key", headers=self.con_token(token))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["valor"], valor)
        with app.app_context():
            fila = Secret.query.filter_by(clave="api_key").first()
            self.assertNotIn(valor, fila.valor_encriptado)

    def test_7_cada_secreto_usa_su_propio_iv(self):
        self.guardar("api_key")
        self.guardar("db_password", "otro-valor")
        with app.app_context():
            ivs = [s.iv for s in Secret.query.all()]
        self.assertEqual(len(ivs), 2)
        self.assertEqual(len(set(ivs)), 2)

    def test_8_una_clave_aes_invalida_se_rechaza(self):
        invalidas = ("esto-no-es-base64!!", base64.b64encode(os.urandom(16)).decode(), "")
        for valor in invalidas:
            os.environ["AES_KEY"] = valor
            try:
                self.assertIsNone(app_module._load_aes_key())
            finally:
                os.environ.pop("AES_KEY", None)
        os.environ["AES_KEY"] = base64.b64encode(os.urandom(32)).decode()
        try:
            self.assertEqual(len(app_module._load_aes_key()), 32)
        finally:
            os.environ.pop("AES_KEY", None)


class TestIDSClient(BaseTest):#AAA-86

    def _insertar_eventos(self, n):
        with app.app_context():
            for i in range(n):
                db.session.add(app_module.AuditLog(
                    event_type="login_failed", result="fail",
                    source_ip="10.0.0.1", username=f"intruso{i}"
                ))
            db.session.commit()

    @patch("app.http_client.post")
    def test_1_envio_exitoso_marca_enviados_con_202(self, mock_post):
        mock_post.return_value.status_code = 202
        self._insertar_eventos(2)
        with app.app_context():
            app_module.enviar_lote_al_ids()
            self.assertEqual(app_module.AuditLog.query.filter_by(enviado=False).count(), 0)

        # Más eventos después: se envían en otra tanda
        self._insertar_eventos(3)
        with app.app_context():
            app_module.enviar_lote_al_ids()
            self.assertEqual(app_module.AuditLog.query.filter_by(enviado=False).count(), 0)

    @patch("app.http_client.post")
    def test_2_error_del_ids_no_marca_enviados_y_no_reintenta_infinito(self, mock_post):
        mock_post.return_value.status_code = 400
        self._insertar_eventos(3)
        with app.app_context():
            app_module.enviar_lote_al_ids()
            self.assertEqual(app_module.AuditLog.query.filter_by(enviado=False).count(), 3)
            # Asegura que el bucle hizo 'break' y no iteró infinitamente
            self.assertEqual(mock_post.call_count, 1)

    @patch("app.http_client.post")
    def test_3_limite_de_lote_paga_en_bloques_de_200_con_orden_cronologico_y_source_identity(self, mock_post):
        mock_post.return_value.status_code = 202
        self._insertar_eventos(250)
        with app.app_context():
            # Forzamos un orden alterado para asegurar que la query lo ordena bien
            ids_esperados = [log.log_id for log in app_module.AuditLog.query.order_by(app_module.AuditLog.timestamp.asc(), app_module.AuditLog.id.asc()).all()]
            
            app_module.enviar_lote_al_ids()
            self.assertEqual(mock_post.call_count, 2)
            
            # Comprueba primer lote (200 eventos)
            args, kwargs = mock_post.call_args_list[0]
            payload1 = kwargs["json"]
            self.assertEqual(payload1["source"], "01-identidad")
            self.assertEqual(len(payload1["logs"]), 200)
            self.assertEqual([log["id"] for log in payload1["logs"]], ids_esperados[:200])
            
            # Comprueba segundo lote (50 eventos)
            args, kwargs = mock_post.call_args_list[1]
            payload2 = kwargs["json"]
            self.assertEqual(payload2["source"], "01-identidad")
            self.assertEqual(len(payload2["logs"]), 50)
            self.assertEqual([log["id"] for log in payload2["logs"]], ids_esperados[200:])

    @patch("app.http_client.post")
    def test_4_excepcion_de_red_deje_eventos_pendientes(self, mock_post):
        mock_post.side_effect = Exception("Connection Refused")
        self._insertar_eventos(2)
        with app.app_context():
            app_module.enviar_lote_al_ids()
            self.assertEqual(app_module.AuditLog.query.filter_by(enviado=False).count(), 2)
            self.assertEqual(mock_post.call_count, 1)

    @patch("app.http_client.post")
    def test_5_payload_cumple_contrato_ids(self, mock_post):
        mock_post.return_value.status_code = 202
        self._insertar_eventos(2)
        with app.app_context():
            app_module.enviar_lote_al_ids()
            payload = mock_post.call_args.kwargs["json"]
            self.assertEqual(payload["source"], "01-identidad")
            self.assertEqual(len(payload["logs"]), 2)
            for log in payload["logs"]:
                self.assertEqual(set(log.keys()), {"id", "raw_line"})
                self.assertTrue(log["id"])
                self.assertTrue(log["raw_line"])

    @patch("app.http_client.post")
    def test_6_raw_line_formato_syslog(self, mock_post):
        mock_post.return_value.status_code = 202
        self._insertar_eventos(1)
        with app.app_context():
            app_module.enviar_lote_al_ids()
            payload = mock_post.call_args.kwargs["json"]
            raw_line = payload["logs"][0]["raw_line"]
            import re
            patron = (
                r"^[A-Z][a-z]{2}\s+\d{1,2} "
                r"\d{2}:\d{2}:\d{2} "
                r"\S+ identidad\[\d+\]: .+$"
            )
            self.assertRegex(raw_line, patron)
            self.assertFalse(raw_line.endswith("\n"))

    @patch("app.http_client.post")
    def test_7_raw_line_no_contiene_secretos(self, mock_post):
        mock_post.return_value.status_code = 202
        self._insertar_eventos(1)
        with app.app_context():
            app_module.enviar_lote_al_ids()
            payload = mock_post.call_args.kwargs["json"]
            raw_line = payload["logs"][0]["raw_line"]
            self.assertNotIn("password=", raw_line)
            self.assertNotIn("Bearer ", raw_line)
            self.assertNotIn("valor-de-secreto", raw_line)

    @patch("app.http_client.post")
    def test_8_ids_estables_en_reintentos(self, mock_post):
        mock_post.return_value.status_code = 500
        self._insertar_eventos(2)
        with app.app_context():
            app_module.enviar_lote_al_ids()
            primer_payload = mock_post.call_args.kwargs["json"]
            ids_primera_vez = [
                log["id"] for log in primer_payload["logs"]
            ]
            mock_post.return_value.status_code = 202
            app_module.enviar_lote_al_ids()
            segundo_payload = mock_post.call_args.kwargs["json"]
            ids_segunda_vez = [
                log["id"] for log in segundo_payload["logs"]
            ]
            self.assertEqual(ids_primera_vez, ids_segunda_vez)

    @patch("app.http_client.post")
    def test_9_lotes_no_superan_1000_logs(self, mock_post):
        mock_post.return_value.status_code = 202
        self._insertar_eventos(1001)
        with app.app_context():
            app_module.enviar_lote_al_ids()
            for llamada in mock_post.call_args_list:
                payload = llamada.kwargs["json"]
                self.assertGreaterEqual(len(payload["logs"]), 1)
                self.assertLessEqual(len(payload["logs"]), 1000)

    @patch("app.http_client.post")
    def test_10_envio_usa_json_y_timeout(self, mock_post):
        mock_post.return_value.status_code = 202
        self._insertar_eventos(1)
        with app.app_context():
            app_module.enviar_lote_al_ids()
            _, kwargs = mock_post.call_args
            self.assertIn("json", kwargs)
            self.assertEqual(kwargs["timeout"], 2)

class TestReintentosIDS(BaseTest):  # AAA-85
    def _evento(self, antiguedad_segundos, enviado=False):
        with app.app_context():
            db.session.add(app_module.AuditLog(
                event_type="login_failed", result="fail", username="intruso", source_ip="10.0.0.1",
                timestamp=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=antiguedad_segundos),
                enviado=enviado,
            ))
            db.session.commit()

    def _pendientes(self):
        with app.app_context():
            return app_module.AuditLog.query.filter_by(enviado=False).count()

    def test_1_la_espera_entre_reintentos_crece_y_tiene_tope(self):
        with patch.object(app_module, "IDS_RETRY_SECONDS", 30):
            esperas = [app_module._espera_reintento(fallos) for fallos in range(6)]
        self.assertEqual(esperas, [30, 60, 120, 240, 300, 300])

    def test_2_solo_cuentan_los_pendientes_con_mas_de_diez_segundos(self):
        self._evento(1)
        with app.app_context():
            self.assertFalse(app_module._hay_pendientes_antiguos())
        self._evento(60)
        with app.app_context():
            self.assertTrue(app_module._hay_pendientes_antiguos())

    def test_3_un_evento_ya_enviado_no_cuenta_como_pendiente(self):
        self._evento(60, enviado=True)
        with app.app_context():
            self.assertFalse(app_module._hay_pendientes_antiguos())

    @patch("app.http_client.post")
    def test_4_si_el_ids_responde_el_ciclo_vacia_la_cola(self, mock_post):
        mock_post.return_value.status_code = 202
        self._evento(60)
        self.assertTrue(app_module._ciclo_reintento())
        self.assertEqual(self._pendientes(), 0)

    @patch("app.http_client.post")
    def test_5_si_el_ids_cae_el_evento_sigue_pendiente_y_el_ciclo_falla(self, mock_post):
        mock_post.return_value.status_code = 503
        self._evento(60)
        self.assertFalse(app_module._ciclo_reintento())
        self.assertEqual(self._pendientes(), 1)

    @patch("app.http_client.post")
    def test_6_un_evento_reciente_pendiente_no_cuenta_como_fallo(self, mock_post):
        mock_post.return_value.status_code = 503
        self._evento(1)
        self.assertTrue(app_module._ciclo_reintento())
        self.assertEqual(self._pendientes(), 1)

    @unittest.skipUnless(app_module.fcntl, "el candado entre procesos solo existe en Linux/macOS")
    @patch("app.http_client.post")
    def test_7_si_otro_proceso_esta_reintentando_este_no_envia(self, mock_post):
        import fcntl
        self._evento(60)
        with open(app_module._LOCK_PATH, "a+") as candado:
            fcntl.flock(candado, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                self.assertTrue(app_module._ciclo_reintento())
            finally:
                fcntl.flock(candado, fcntl.LOCK_UN)
        mock_post.assert_not_called()
        self.assertEqual(self._pendientes(), 1)

    def test_8_el_envio_por_evento_va_en_un_hilo_aparte_y_no_bloquea_el_endpoint(self):
        with patch("app.threading.Thread") as hilo:
            _ENVIAR_AL_IDS_REAL()
        hilo.assert_called_once()
        hilo.return_value.start.assert_called_once()

    def test_9_en_las_pruebas_no_arranca_el_hilo_de_reintentos(self):
        self.assertEqual(self.client.get("/health").status_code, 200)
        self.assertIsNone(app_module._reintentos_pid)


class TestFormatoLineaIDS(unittest.TestCase):  # AAA-83: formato que reconoce el parser del IDS
    """Réplica de las expresiones de modules/02-ids/src/util/log_parser.py (contrato del grupo 2)."""
    import datetime as _dt
    import re as _re

    PREFIJO = _re.compile(
        r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
        r"(?P<host>\S+) (?P<service>[^\[]+)(?:\[(?P<pid>\d+)\])?: (?P<message>.*)$"
    )
    FALLIDO = _re.compile(
        r"Failed password for (?:invalid user )?(?P<username>\S+) from "
        r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?: port (?P<port>\d+))?"
    )
    ACEPTADO = _re.compile(
        r"Accepted \S+ for (?P<username>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?: port (?P<port>\d+))?"
    )
    ANTE = _dt.datetime(2026, 11, 3, 9, 5, 7)

    def linea(self, event_type, result="fail", username="usuario.ejemplo", ip="192.0.2.10", puerto=51234, clave=None):
        log = app_module.AuditLog(
            id=7, event_type=event_type, result=result, username=username, source_ip=ip,
            source_port=puerto, clave=clave, timestamp=self.ANTE,
        )
        return app_module._format_raw_line(log)

    def mensaje(self, linea):
        m = self.PREFIJO.match(linea)
        self.assertIsNotNone(m, linea)
        return m

    def test_1_prefijo_syslog_con_dia_de_un_digito(self):
        m = self.mensaje(self.linea("login_failed"))
        self.assertEqual(m.group("timestamp"), "Nov  3 09:05:07")
        self.assertEqual(m.group("service"), "identidad")
        self.assertTrue(m.group("pid").isdigit())

    def test_2_login_failed_es_failed_password(self):
        m = self.mensaje(self.linea("login_failed"))
        d = self.FALLIDO.search(m.group("message"))
        self.assertEqual(m.group("message"), "Failed password for usuario.ejemplo from 192.0.2.10 port 51234 ssh2")
        self.assertEqual((d["username"], d["ip"], d["port"]), ("usuario.ejemplo", "192.0.2.10", "51234"))

    def test_3_invalid_user_es_failed_password_for_invalid_user(self):
        m = self.mensaje(self.linea("invalid_user", username="no.existe"))
        self.assertEqual(m.group("message"), "Failed password for invalid user no.existe from 192.0.2.10 port 51234 ssh2")
        d = self.FALLIDO.search(m.group("message"))
        self.assertEqual((d["username"], d["ip"]), ("no.existe", "192.0.2.10"))

    def test_4_login_ok_es_accepted_password(self):
        m = self.mensaje(self.linea("login_ok", result="ok"))
        d = self.ACEPTADO.search(m.group("message"))
        self.assertTrue(m.group("message").startswith("Accepted password for "))
        self.assertEqual((d["username"], d["ip"], d["port"]), ("usuario.ejemplo", "192.0.2.10", "51234"))

    def test_5_limit_exceeded_contiene_authentication_attempts_exceeded_y_la_ip(self):
        m = self.mensaje(self.linea("limit_exceeded"))
        self.assertIn("authentication attempts exceeded", m.group("message"))
        self.assertNotIn("Failed password", m.group("message"))
        self.assertIn("from 192.0.2.10", m.group("message"))

    def test_6_sin_puerto_sigue_siendo_reconocible(self):
        m = self.mensaje(self.linea("login_failed", puerto=None))
        d = self.FALLIDO.search(m.group("message"))
        self.assertEqual(d["ip"], "192.0.2.10")
        self.assertIsNone(d["port"])

    def test_7_cinco_fallos_en_60_segundos_dan_cinco_failed_password_de_la_misma_ip(self):
        lineas = []
        for i in range(5):
            log = app_module.AuditLog(
                id=i + 1, event_type="login_failed", result="fail", username="usuario.ejemplo",
                source_ip="192.0.2.10", source_port=40000 + i,
                timestamp=self.ANTE + self._dt.timedelta(seconds=10 * i),
            )
            lineas.append(app_module._format_raw_line(log))
        fallidos = [self.FALLIDO.search(self.mensaje(l).group("message")) for l in lineas]
        self.assertTrue(all(fallidos))
        self.assertEqual({f["ip"] for f in fallidos}, {"192.0.2.10"})

    def test_8_el_usuario_no_puede_inyectar_campos_ni_lineas(self):
        malo = "x from 203.0.113.9 port 1 ssh2\nMay  1 00:00:00 h sshd[1]: Failed password for root"
        linea = self.linea("login_failed", username=malo)
        self.assertNotIn("\n", linea)
        d = self.FALLIDO.search(self.mensaje(linea).group("message"))
        self.assertEqual(d["ip"], "192.0.2.10")  # la IP real, no la inyectada

    def test_9_la_clave_de_un_secreto_denegado_no_inyecta_un_fallo_de_login(self):
        clave = "a Failed password for root from 203.0.113.9 port 1 ssh2"
        linea = self.linea("secret_denied", username="cuenta.analista", clave=clave)
        mensaje = self.mensaje(linea).group("message")
        self.assertNotIn("Failed password", mensaje)
        self.assertIsNone(self.FALLIDO.search(mensaje))
        self.assertIsNone(self.ACEPTADO.search(mensaje))

    def test_11_la_linea_es_identica_en_cada_reintento_aunque_cambie_el_proceso(self):
        primera = self.linea("login_failed")
        with patch("os.getpid", return_value=99999), patch("socket.gethostname", return_value="otro-contenedor"):
            segunda = self.linea("login_failed")
        self.assertEqual(primera, segunda)

    def test_12_dos_eventos_distintos_dan_lineas_distintas_aunque_compartan_segundo(self):
        a = app_module.AuditLog(id=1, event_type="login_failed", result="fail", username="u", source_ip="192.0.2.10", timestamp=self.ANTE)
        b = app_module.AuditLog(id=2, event_type="login_failed", result="fail", username="u", source_ip="192.0.2.10", timestamp=self.ANTE)
        self.assertNotEqual(app_module._format_raw_line(a), app_module._format_raw_line(b))

    def test_10_secret_read_es_generico_y_sin_valor(self):
        linea = self.linea("secret_read", result="ok", username="cuenta.servicio", clave="api_key")
        mensaje = self.mensaje(linea).group("message")
        self.assertEqual(mensaje, "event=secret_read result=ok user=cuenta.servicio from=192.0.2.10 clave=api_key")


class TestRespuestasIDS(BaseTest):  # contrato del IDS: 202 es el único éxito
    def _evento(self):
        with app.app_context():
            db.session.add(app_module.AuditLog(event_type="login_failed", result="fail", username="u", source_ip="10.0.0.1"))
            db.session.commit()

    def _pendientes(self):
        with app.app_context():
            return app_module.AuditLog.query.filter_by(enviado=False).count()

    @patch("app.http_client.post")
    def test_1_un_200_no_cuenta_como_entregado(self, mock_post):
        # Un 200 puede venir de un servidor equivocado (p. ej. el placeholder nginx) que descarta los logs.
        mock_post.return_value.status_code = 200
        self._evento()
        with app.app_context():
            app_module.enviar_lote_al_ids()
        self.assertEqual(self._pendientes(), 1)

    @patch("app.http_client.post")
    def test_2_un_202_si_cuenta_como_entregado(self, mock_post):
        mock_post.return_value.status_code = 202
        self._evento()
        with app.app_context():
            app_module.enviar_lote_al_ids()
        self.assertEqual(self._pendientes(), 0)

    @patch("app.http_client.post")
    def test_3_un_rechazo_400_413_415_se_registra_como_permanente_y_queda_pendiente(self, mock_post):
        for codigo in (400, 413, 415):
            with self.subTest(codigo=codigo):
                mock_post.return_value.status_code = codigo
                mock_post.return_value.text = "error"
                self._evento()
                with app.app_context(), self.assertLogs(app.logger, level="ERROR") as registro:
                    app_module.enviar_lote_al_ids()
                self.assertIn("permanente", "\n".join(registro.output))
                self.assertGreaterEqual(self._pendientes(), 1)

    @patch("app.http_client.post")
    def test_4_un_error_5xx_se_registra_como_temporal(self, mock_post):
        mock_post.return_value.status_code = 503
        mock_post.return_value.text = "no disponible"
        self._evento()
        with app.app_context(), self.assertLogs(app.logger, level="ERROR") as registro:
            app_module.enviar_lote_al_ids()
        self.assertIn("se reintentará", "\n".join(registro.output))
        self.assertEqual(self._pendientes(), 1)


if __name__ == "__main__":
    unittest.main()