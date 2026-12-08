"""AAA-109 · Tests de contrato de POST /auth/login (Módulo 1, openapi.yaml).

Cada llamada va contra el servicio real y `call` valida la respuesta contra el openapi.yaml:
si el código de estado, las cabeceras o el cuerpo no cumplen el contrato, el test falla.
Además se comprueba el comportamiento esperado de cada caso.
"""
import uuid

import pytest


def _nombre_nuevo():
    # Usuario distinto en cada llamada: los fallos de login se cuentan por usuario e IP (límite de 5)
    # y así estos tests no bloquean al usuario compartido de la sesión ni se bloquean entre sí.
    return f"contrato.login.{uuid.uuid4().hex[:10]}"


def test_login_200_credenciales_correctas(call, usuario):
    r = call("POST", "/auth/login", json={"username": usuario["username"], "password": usuario["password"]})
    assert r.status_code == 200
    cuerpo = r.json()
    assert isinstance(cuerpo["token"], str) and cuerpo["token"]
    assert cuerpo["user"]["username"] == usuario["username"]


@pytest.mark.parametrize("falta", ["username", "password", "ambos"])
def test_login_400_faltan_campos(call, usuario, falta):
    cuerpo = {"username": usuario["username"], "password": usuario["password"]}
    if falta == "ambos":
        cuerpo = {}
    else:
        cuerpo.pop(falta)
    r = call("POST", "/auth/login", json=cuerpo)
    assert r.status_code == 400
    assert "token" not in r.json()


def test_login_401_contrasena_incorrecta(call, usuario):
    r = call("POST", "/auth/login", json={"username": usuario["username"], "password": "contrasena-incorrecta"})
    assert r.status_code == 401
    assert "token" not in r.json()


def test_login_401_usuario_inexistente(call):
    r = call("POST", "/auth/login", json={"username": _nombre_nuevo(), "password": "contrasena-incorrecta"})
    assert r.status_code == 401
    assert "token" not in r.json()


def test_login_429_tras_cinco_fallos_con_retry_after(call):
    username = _nombre_nuevo()
    codigos = []
    for _ in range(5):
        r = call("POST", "/auth/login", json={"username": username, "password": "contrasena-incorrecta"})
        codigos.append(r.status_code)
    assert codigos == [401, 401, 401, 401, 429]
    assert int(r.headers["Retry-After"]) > 0
    assert "token" not in r.json()
