"""
Un caso 200 por endpoint, para dejar montado el CI.
"""


def test_login_200_cumple_el_contrato(call, usuario):
    r = call("POST", "/auth/login", json={"username": usuario["username"], "password": usuario["password"]})
    assert r.status_code == 200


def test_validate_200_cumple_el_contrato(call, token):
    r = call("GET", "/auth/validate", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
