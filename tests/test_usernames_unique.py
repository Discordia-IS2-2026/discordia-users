"""El nombre de usuario es unico sin distinguir mayusculas (US Amigos: se agrega por nombre)."""

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email):
    return await client.post("/auth/register", json={"name": name, "email": email, "password": VALID_PASSWORD})


def _profile(name):
    return {"name": name, "bio": None, "avatar_url": None, "custom_status": None, "custom_status_emoji": None}


async def test_register_rejects_same_name_with_other_case(client):
    assert (await _register(client, "Ana", "unique_ana@test.com")).status_code == 201

    response = await _register(client, "aNA", "unique_ana2@test.com")
    assert response.status_code == 409
    assert response.json()["title"] == "username already exists"


async def test_update_profile_rejects_name_of_another_account(client):
    await _register(client, "Ana", "unique_upd_ana@test.com")
    beto = (await _register(client, "Beto", "unique_upd_beto@test.com")).json()
    headers = {"Authorization": f"Bearer {beto['access_token']}"}

    taken = await client.put("/users/me", headers=headers, json=_profile("ANA"))
    assert taken.status_code == 409

    # Cambiar solo las mayusculas del propio nombre esta permitido.
    own = await client.put("/users/me", headers=headers, json=_profile("BETO"))
    assert own.status_code == 200
    assert own.json()["name"] == "BETO"


async def test_database_enforces_the_unique_index(db_session):
    await db_session.execute(
        text("INSERT INTO users (name, email, role, status) VALUES ('Zoe', 'unique_z1@test.com', 'user', 'active')")
    )
    with pytest.raises(IntegrityError):
        await db_session.execute(
            text("INSERT INTO users (name, email, role, status) VALUES ('zoe', 'unique_z2@test.com', 'user', 'active')")
        )
    await db_session.rollback()
