"""AAA-111 · Tests de contrato de GET /secrets/{clave} (Módulo 1, openapi.yaml).

Cada llamada va contra el servicio real y `call` valida la respuesta contra el openapi.yaml.
Casos: 200 (cuenta dueña), 401 (sin token / token inválido), 403 (rol o módulo que no es el dueño)
y 404 (clave inexistente). El secreto `api_key` lo siembra el CI desde variables de entorno y su
dueña es la cuenta `servicio`.
"""
import pytest

CLAVE = "api_key"


def _cabecera(token):
    return {"Authorization": f"Bearer {token}"}


def test_secret_200_cuenta_duena(call, token_servicio, valor_api_key):
    r = call("GET", f"/secrets/{CLAVE}", headers=_cabecera(token_servicio))
    assert r.status_code == 200
    cuerpo = r.json()
    assert cuerpo["clave"] == CLAVE
    assert cuerpo["valor"] == valor_api_key
    assert r.headers.get("Cache-Control") == "no-store"


@pytest.mark.parametrize(
    "cabeceras",
    [{}, {"Authorization": "Bearer token-invalido"}],
    ids=["sin_token", "token_invalido"],
)
def test_secret_401_sin_autenticacion_valida(call, cabeceras):
    r = call("GET", f"/secrets/{CLAVE}", headers=cabeceras)
    assert r.status_code == 401
    assert "valor" not in r.json()


def test_secret_403_rol_distinto_de_servicio(call, token):
    # `token` es el de un usuario registrado con /auth/register, que siempre es analista.
    r = call("GET", f"/secrets/{CLAVE}", headers=_cabecera(token))
    assert r.status_code == 403
    assert "valor" not in r.json()


def test_secret_403_cuenta_servicio_de_otro_modulo(call, token_otra_servicio):
    r = call("GET", f"/secrets/{CLAVE}", headers=_cabecera(token_otra_servicio))
    assert r.status_code == 403
    assert "valor" not in r.json()


def test_secret_404_clave_inexistente(call, token_servicio):
    r = call("GET", "/secrets/clave_que_no_existe", headers=_cabecera(token_servicio))
    assert r.status_code == 404
    assert "valor" not in r.json()
