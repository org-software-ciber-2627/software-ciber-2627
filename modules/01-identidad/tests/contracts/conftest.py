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


def _login(usuario):
    r = requests.post(
        f"{BASE_URL}/auth/login",
        json={"username": usuario["username"], "password": usuario["password"]},
        timeout=TIMEOUT,
    )
    assert r.status_code == 200, f"Login de preparación fallido: {r.status_code} {r.text}"
    return r.json()["token"]


@pytest.fixture(scope="session")
def token(usuario):
    """Token compartido por toda la sesión: los tests no deben revocarlo."""
    return _login(usuario)


@pytest.fixture
def nuevo_token(usuario):
    """Token recién emitido para cada test; sirve para los que lo revocan con /auth/logout."""
    return _login(usuario)
