"""Infraestructura de los tests de contrato del Módulo 1 (Identidad).

Cada llamada se hace contra el servicio REAL y la respuesta se valida contra
modules/01-identidad/contract/openapi.yaml. Si la respuesta no cumple el contrato
(campo que falta, tipo distinto, código de estado no documentado...), el test falla.
"""
import os
import uuid
from pathlib import Path

import pytest
import requests
import yaml
from openapi_core import OpenAPI
from openapi_core.contrib.requests import RequestsOpenAPIRequest, RequestsOpenAPIResponse

BASE_URL = os.environ.get("CONTRACT_BASE_URL", "http://localhost:8001").rstrip("/")
SPEC_PATH = Path(__file__).resolve().parents[2] / "contract" / "openapi.yaml"
TIMEOUT = 10


def _variable_requerida(nombre):
    """Lee una variable de entorno. En el CI, si falta, el test falla (no se salta en silencio);
    en local, se salta con un mensaje que explica cómo definirla."""
    valor = os.environ.get(nombre)
    if valor:
        return valor
    mensaje = (
        f"Falta la variable de entorno {nombre}: tiene que tener el mismo valor que en el .env "
        "con el que se levantó Identidad (ver README del módulo)."
    )
    if os.environ.get("CI"):
        pytest.fail(mensaje)
    pytest.skip(mensaje)


def _login(username, password):
    r = requests.post(
        f"{BASE_URL}/auth/login",
        json={"username": username, "password": password},
        timeout=TIMEOUT,
    )
    assert r.status_code == 200, f"Login de preparación fallido ({username}): {r.status_code} {r.text}"
    return r.json()["token"]


@pytest.fixture(scope="session")
def base_url():
    return BASE_URL


@pytest.fixture(scope="session")
def openapi():
    spec = yaml.safe_load(SPEC_PATH.read_text(encoding="utf-8"))
    # Validamos contra la URL que estamos probando, sea local o la del CI.
    spec["servers"] = [{"url": BASE_URL}]
    return OpenAPI.from_dict(spec)


@pytest.fixture(scope="session")
def call(openapi):
    """Hace la petición real y valida la respuesta contra el openapi.yaml."""
    session = requests.Session()

    def _call(method, path, **kwargs):
        request = requests.Request(method, BASE_URL + path, **kwargs)
        response = session.send(request.prepare(), timeout=TIMEOUT)
        openapi.validate_response(RequestsOpenAPIRequest(request), RequestsOpenAPIResponse(response))
        return response

    return _call


@pytest.fixture(scope="session")
def usuario():
    """Usuario único por ejecución: no hace falta ninguna contraseña en el repositorio
    y los fallos de login de otras pruebas no activan el límite de intentos (por usuario e IP)."""
    sufijo = uuid.uuid4().hex[:10]
    datos = {
        "username": f"contrato.{sufijo}",
        "email": f"contrato.{sufijo}@ciberurjc.local",
        "password": uuid.uuid4().hex,
    }
    r = requests.post(f"{BASE_URL}/auth/register", json=datos, timeout=TIMEOUT)
    assert r.status_code == 201, f"No se pudo crear el usuario de prueba: {r.status_code} {r.text}"
    return datos


@pytest.fixture(scope="session")
def token(usuario):
    """Token compartido por toda la sesión (rol analista): los tests no deben revocarlo."""
    return _login(usuario["username"], usuario["password"])


@pytest.fixture
def nuevo_token(usuario):
    """Token recién emitido para cada test; sirve para los que lo revocan con /auth/logout."""
    return _login(usuario["username"], usuario["password"])


# ── Cuentas de servicio y secreto sembrado (para /secrets/{clave}) ──────────────────────────
# Las siembra Identidad al arrancar desde variables de entorno; el CI las genera aleatorias.

@pytest.fixture(scope="session")
def token_servicio():
    """Cuenta `servicio`: dueña del secreto `api_key`."""
    return _login("servicio", _variable_requerida("SERVICE_PASSWORD"))


@pytest.fixture(scope="session")
def token_otra_servicio():
    """Cuenta `svc-ids`: de rol servicio pero no dueña de `api_key`."""
    return _login("svc-ids", _variable_requerida("SERVICE_PASSWORD_IDS"))


@pytest.fixture(scope="session")
def valor_api_key():
    return _variable_requerida("SECRET_API_KEY")
