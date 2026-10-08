import uuid

from sqlalchemy import select

from app.core.security import create_access_token
from app.models.models import RefreshToken, User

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


async def _get_user_by_email(db_session, email):
    return (
        (await db_session.execute(select(User).where(User.email == email)))
        .scalars()
        .first()
    )


async def _make_staff(client, db_session, name, email):
    """Registra un usuario, le pone rol staff en la DB y firma un access
    token con ese rol (el endpoint lee el rol del JWT, no de la fila)."""
    session = await _register(client, name, email)
    user_id = uuid.UUID(session["user"]["id"])

    user = await _get_user(db_session, str(user_id))
    user.role = "staff"
    await db_session.commit()

    token = create_access_token(str(user_id), "staff")
    return {"Authorization": f"Bearer {token}"}


async def _suspend(client, headers, user_id, reason="Spam reiterado en servidores"):
    return await client.post(
        f"/admin/users/{user_id}/suspend", headers=headers, json={"reason": reason}
    )


class TestSuspensionExitosa:
    async def test_staff_suspende_un_usuario_y_queda_suspendido(
        self, client, db_session
    ):
        headers = await _make_staff(
            client, db_session, "Staff Suspende", "sus_staff@test.com"
        )
        staff_id = (await _get_user_by_email(db_session, "sus_staff@test.com")).id
        objetivo = await _register(client, "Mala Conducta", "sus_objetivo@test.com")

        response = await _suspend(client, headers, objetivo["user"]["id"])

        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "suspended"
        assert body["email"] == "sus_objetivo@test.com"

        fila = await _get_user(db_session, objetivo["user"]["id"])
        assert fila.status == "suspended"
        assert fila.suspended_at is not None
        assert fila.suspended_reason == "Spam reiterado en servidores"
        assert fila.suspended_by == staff_id

    async def test_el_motivo_guardado_queda_sin_espacios_extremos(
        self, client, db_session
    ):
        headers = await _make_staff(
            client, db_session, "Staff Motivo", "sus_motivo_staff@test.com"
        )
        objetivo = await _register(client, "Motiva", "sus_motivo@test.com")

        response = await _suspend(
            client, headers, objetivo["user"]["id"], reason="   Hostigamiento   "
        )

        assert response.status_code == 200
        fila = await _get_user(db_session, objetivo["user"]["id"])
        assert fila.suspended_reason == "Hostigamiento"

    async def test_los_refresh_tokens_activos_quedan_revocados(
        self, client, db_session
    ):
        headers = await _make_staff(
            client, db_session, "Staff Tokens", "sus_tokens_staff@test.com"
        )
        objetivo = await _register(client, "Token User", "sus_tokens@test.com")
        objetivo_id = uuid.UUID(objetivo["user"]["id"])

        sin_revocar = (
            (
                await db_session.execute(
                    select(RefreshToken).where(
                        RefreshToken.user_id == objetivo_id,
                        RefreshToken.revoked_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(sin_revocar) == 1

        response = await _suspend(client, headers, objetivo["user"]["id"])
        assert response.status_code == 200

        db_session.expire_all()
        sin_revocar = (
            (
                await db_session.execute(
                    select(RefreshToken).where(
                        RefreshToken.user_id == objetivo_id,
                        RefreshToken.revoked_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        )
        assert sin_revocar == []

    async def test_el_access_token_en_vigor_deja_de_servir(self, client, db_session):
        """CA2: la sesión activa se invalida al momento de la suspensión."""
        headers = await _make_staff(
            client, db_session, "Staff Sesion", "sus_sesion_staff@test.com"
        )
        objetivo = await _register(client, "Sesion Activa", "sus_sesion@test.com")

        # el usuario tiene una sesión abierta y funcionando
        antes = await client.get("/users/me", headers=_auth(objetivo))
        assert antes.status_code == 200

        response = await _suspend(client, headers, objetivo["user"]["id"])
        assert response.status_code == 200

        # el mismo access token ahora es rechazado
        despues = await client.get("/users/me", headers=_auth(objetivo))
        assert despues.status_code == 401


class TestSinPermisos:
    async def test_sin_token_responde_401(self, client, db_session):
        objetivo = await _register(client, "Sin Token", "sus_sin_token@test.com")

        response = await client.post(
            f"/admin/users/{objetivo['user']['id']}/suspend",
            json={"reason": "motivo"},
        )

        assert response.status_code == 401

    async def test_usuario_normal_responde_403(self, client, db_session):
        """CA3: sin rol de staff no se puede suspender."""
        session = await _register(client, "Normal User", "sus_normal@test.com")
        objetivo = await _register(client, "Objetivo", "sus_normal_obj@test.com")

        response = await _suspend(client, _auth(session), objetivo["user"]["id"])

        assert response.status_code == 403
        assert response.json()["detail"] == "Se requiere rol de staff."


class TestValidaciones:
    async def test_no_se_puede_suspender_a_uno_mismo(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Self", "sus_self@test.com"
        )
        staff_id = (await _get_user_by_email(db_session, "sus_self@test.com")).id

        response = await _suspend(client, headers, str(staff_id))

        assert response.status_code == 403
        assert response.json()["detail"] == "No podés suspender tu propia cuenta."

    async def test_no_se_puede_suspender_a_otro_staff(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Uno", "sus_staff_uno@test.com"
        )
        await _make_staff(client, db_session, "Staff Dos", "sus_staff_dos@test.com")
        otro_staff_id = (await _get_user_by_email(db_session, "sus_staff_dos@test.com")).id

        response = await _suspend(client, headers, str(otro_staff_id))

        assert response.status_code == 403
        assert (
            response.json()["detail"]
            == "No se puede suspender a una cuenta con rol staff."
        )

    async def test_suspender_dos_veces_responde_409(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Doble", "sus_doble_staff@test.com"
        )
        objetivo = await _register(client, "Doble", "sus_doble@test.com")

        primera = await _suspend(client, headers, objetivo["user"]["id"])
        segunda = await _suspend(client, headers, objetivo["user"]["id"])

        assert primera.status_code == 200
        assert segunda.status_code == 409
        assert segunda.json()["detail"] == "La cuenta ya está suspendida."

    async def test_usuario_inexistente_responde_404(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff 404", "sus_404_staff@test.com"
        )

        response = await _suspend(client, headers, str(uuid.uuid4()))

        assert response.status_code == 404

    async def test_motivo_solo_espacios_responde_400(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Vacio", "sus_vacio_staff@test.com"
        )
        objetivo = await _register(client, "Vacio", "sus_vacio@test.com")

        response = await _suspend(client, headers, objetivo["user"]["id"], reason="   ")

        assert response.status_code == 400
        assert response.json()["status"] == 400

    async def test_motivo_a_largo_responde_400(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Largo", "sus_largo_staff@test.com"
        )
        objetivo = await _register(client, "Largo", "sus_largo@test.com")

        response = await _suspend(
            client, headers, objetivo["user"]["id"], reason="x" * 501
        )

        assert response.status_code == 400

    async def test_sin_motivo_responde_400(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff SinMotivo", "sus_sinmotivo_staff@test.com"
        )
        objetivo = await _register(client, "SinMotivo", "sus_sinmotivo@test.com")

        response = await client.post(
            f"/admin/users/{objetivo['user']['id']}/suspend", headers=headers
        )

        assert response.status_code == 400
