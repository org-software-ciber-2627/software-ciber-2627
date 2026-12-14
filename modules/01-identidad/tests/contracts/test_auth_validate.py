"""AAA-110 · Tests de contrato de GET /auth/validate (Módulo 1, openapi.yaml).

Cada llamada va contra el servicio real y `call` valida la respuesta contra el openapi.yaml.
Además se comprueba el comportamiento esperado de cada caso.
"""
import requests


def _cabecera(token):
    return {"Authorization": f"Bearer {token}"}


def _comprobar_401(r):
    assert r.status_code == 401
    cuerpo = r.json()
    assert cuerpo["valid"] is False
    assert cuerpo["error"]


def test_validate_200_token_valido(call, token, usuario):
    r = call("GET", "/auth/validate", headers=_cabecera(token))
    assert r.status_code == 200
    cuerpo = r.json()
    assert cuerpo["valid"] is True
    assert isinstance(cuerpo["user_id"], int)
    assert cuerpo["username"] == usuario["username"]
    assert cuerpo["role"] == "analista"


def test_validate_401_sin_token(call):
    _comprobar_401(call("GET", "/auth/validate"))


def test_validate_401_cabecera_sin_bearer(call, token):
    _comprobar_401(call("GET", "/auth/validate", headers={"Authorization": token}))


def test_validate_401_token_con_firma_invalida(call, token):
    cabecera, carga, _firma = token.split(".")
    manipulado = f"{cabecera}.{carga}.{'A' * 43}"
    _comprobar_401(call("GET", "/auth/validate", headers=_cabecera(manipulado)))


def test_validate_401_token_revocado_tras_logout(call, base_url, nuevo_token):
    r = requests.post(f"{base_url}/auth/logout", headers=_cabecera(nuevo_token), timeout=10)
    assert r.status_code == 200
    _comprobar_401(call("GET", "/auth/validate", headers=_cabecera(nuevo_token)))
