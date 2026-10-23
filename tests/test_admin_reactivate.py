import uuid

from sqlalchemy import select

from app.core.security import create_access_token
from app.models.models import User

VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


async def _get_user(db_session, user_id):
    return (
        (await db_session.execute(select(User).where(User.id == uuid.UUID(user_id))))
        .scalars()
        .first()
    )


async def _make_staff(client, db_session, name, email):
    session = await _register(client, name, email)
    user_id = uuid.UUID(session["user"]["id"])

    user = await _get_user(db_session, str(user_id))
    user.role = "staff"
    await db_session.commit()

    token = create_access_token(str(user_id), "staff")
    return {"Authorization": f"Bearer {token}"}


async def _suspend(client, headers, user_id, reason="Violación de términos"):
    response = await client.post(
        f"/admin/users/{user_id}/suspend", headers=headers, json={"reason": reason}
    )
    assert response.status_code == 200


async def _reactivate(client, headers, user_id):
    return await client.post(
        f"/admin/users/{user_id}/reactivate", headers=headers
    )


class TestReactivacionExitosa:
    async def test_staff_reactiva_una_cuenta_suspendida(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Reactiva", "rea_staff@test.com"
        )
        objetivo = await _register(client, "Suspendida Rea", "rea_objetivo@test.com")
        objetivo_id = objetivo["user"]["id"]
        await _suspend(client, headers, objetivo_id)

        response = await _reactivate(client, headers, objetivo_id)

        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "active"
        assert body["email"] == "rea_objetivo@test.com"

        db_session.expire_all()
        fila = await _get_user(db_session, objetivo_id)
        assert fila.status == "active"
        assert fila.suspended_at is None
        assert fila.suspended_by is None
        assert fila.suspended_reason is None

    async def test_el_usuario_puede_volver_a_iniciar_sesion(self, client, db_session):
        """CA1: tras reactivar, el login funciona de nuevo."""
        headers = await _make_staff(
            client, db_session, "Staff Login", "rea_login_staff@test.com"
        )
        objetivo = await _register(client, "Login Rea", "rea_login@test.com")
        await _suspend(client, headers, objetivo["user"]["id"])

        await _reactivate(client, headers, objetivo["user"]["id"])

        response = await client.post(
            "/auth/login",
            json={"email": "rea_login@test.com", "password": VALID_PASSWORD},
        )
        assert response.status_code == 200

    async def test_el_perfil_publico_vuelve_a_estar_disponible(
        self, client, db_session
    ):
        """CA1: tras reactivar, el perfil público vuelve a aparecer."""
        headers = await _make_staff(
            client, db_session, "Staff Perfil", "rea_perfil_staff@test.com"
        )
        observador = await _register(client, "Observador", "rea_observador@test.com")
        objetivo = await _register(client, "Visible Rea", "rea_perfil@test.com")
        objetivo_id = objetivo["user"]["id"]
        await _suspend(client, headers, objetivo_id)

        oculto = await client.get(
            "/users", headers=_auth(observador), params={"ids": objetivo_id}
        )
        assert oculto.json() == []

        await _reactivate(client, headers, objetivo_id)

        visible = await client.get(
            "/users", headers=_auth(observador), params={"ids": objetivo_id}
        )
        assert [user["id"] for user in visible.json()] == [objetivo_id]


class TestSinPermisos:
    async def test_sin_token_responde_401(self, client, db_session):
        objetivo = await _register(client, "Sin Token", "rea_sin_token@test.com")
        headers = await _make_staff(
            client, db_session, "Staff 401", "rea_401_staff@test.com"
        )
        await _suspend(client, headers, objetivo["user"]["id"])

        response = await client.post(f"/admin/users/{objetivo['user']['id']}/reactivate")

        assert response.status_code == 401

    async def test_usuario_normal_responde_403(self, client, db_session):
        """CA3: sin rol de staff no se puede reactivar."""
        staff_headers = await _make_staff(
            client, db_session, "Staff Sus", "rea_staff_sus@test.com"
        )
        session = await _register(client, "Normal User", "rea_normal@test.com")
        objetivo = await _register(client, "Objetivo", "rea_normal_obj@test.com")
        await _suspend(client, staff_headers, objetivo["user"]["id"])

        response = await _reactivate(client, _auth(session), objetivo["user"]["id"])

        assert response.status_code == 403
        assert response.json()["detail"] == "Se requiere rol de staff."


class TestValidaciones:
    async def test_cuenta_ya_activa_responde_409(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Activa", "rea_activa_staff@test.com"
        )
        objetivo = await _register(client, "Ya Activa", "rea_activa@test.com")

        response = await _reactivate(client, headers, objetivo["user"]["id"])

        assert response.status_code == 409
        assert response.json()["detail"] == "La cuenta no está suspendida."

    async def test_usuario_inexistente_responde_404(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff 404", "rea_404_staff@test.com"
        )

        response = await _reactivate(client, headers, str(uuid.uuid4()))

        assert response.status_code == 404