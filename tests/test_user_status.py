import uuid

from sqlalchemy import select

from app.models.models import User

VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


class TestUserStatusDefault:
    async def test_register_returns_status_active(self, client):
        session = await _register(client, "Ana Perez", "status_ana@test.com")

        assert session["user"]["status"] == "active"

    async def test_registered_user_is_active_in_the_database(self, client, db_session):
        session = await _register(client, "Beto Gomez", "status_beto@test.com")
        user_id = uuid.UUID(session["user"]["id"])

        result = await db_session.execute(select(User).where(User.id == user_id))
        user = result.scalars().first()

        assert user is not None
        assert user.status == "active"

    async def test_suspension_fields_start_as_null(self, client, db_session):
        session = await _register(client, "Carla Diaz", "status_carla@test.com")
        user_id = uuid.UUID(session["user"]["id"])

        result = await db_session.execute(select(User).where(User.id == user_id))
        user = result.scalars().first()

        assert user.suspended_at is None
        assert user.suspended_by is None
        assert user.suspended_reason is None


class TestUserStatusEnumRoundTrip:
    async def test_status_accepts_the_two_known_values(self, client, db_session):
        # El enum del ORM y el tipo de la DB tienen que coincidir: si difieren,
        # el INSERT revienta con un error de encoding de enum.
        for value in ("active", "suspended"):
            session = await _register(client, f"user{value}", f"enum_{value}@test.com")
            user_id = uuid.UUID(session["user"]["id"])

            user = (
                await db_session.execute(select(User).where(User.id == user_id))
            ).scalars().first()
            user.status = value
            await db_session.commit()

            await db_session.refresh(user)
            assert user.status == value

    async def test_unknown_status_value_is_rejected(self, client, db_session):
        session = await _register(client, "Dario Ruiz", "enum_dario@test.com")
        user_id = uuid.UUID(session["user"]["id"])

        user = (
            await db_session.execute(select(User).where(User.id == user_id))
        ).scalars().first()
        user.status = "banned"

        try:
            await db_session.commit()
        except Exception:
            await db_session.rollback()
        else:
            raise AssertionError("El enum deberia rechazar un valor fuera de UserStatus")
