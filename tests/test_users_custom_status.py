import uuid

VALID_PASSWORD = "Abcdefg1"
MAX_STATUS_LENGTH = 64


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


async def _update_profile(client, session, custom_status, *, name="Beto Gomez"):
    return await client.put(
        "/users/me",
        headers=_auth(session),
        json={
            "name": name,
            "bio": None,
            "avatar_url": None,
            "custom_status": custom_status,
        },
    )


class TestCustomStatusCA1:
    """CA1: guardar un texto corto y verlo en el perfil y en las listas."""

    async def test_saved_status_is_returned_in_own_profile(self, client):
        beto = await _register(client, "Beto Gomez", "status_me@test.com")

        response = await _update_profile(client, beto, "Programando el TP")

        assert response.status_code == 200
        assert response.json()["custom_status"] == "Programando el TP"

        me = await client.get("/users/me", headers=_auth(beto))
        assert me.status_code == 200
        assert me.json()["custom_status"] == "Programando el TP"

    async def test_status_is_visible_in_public_profile_and_member_lists(self, client):
        ana = await _register(client, "Ana", "status_public_ana@test.com")
        beto = await _register(client, "Beto Gomez", "status_public_beto@test.com")
        await _update_profile(client, beto, "Escuchando musica")

        profile = await client.get(
            f"/users/{beto['user']['id']}", headers=_auth(ana)
        )
        assert profile.status_code == 200
        assert profile.json()["custom_status"] == "Escuchando musica"

        # La lista de miembros resuelve perfiles con GET /users?ids=...
        listing = await client.get(
            "/users",
            headers=_auth(ana),
            params={"ids": beto["user"]["id"]},
        )
        assert listing.status_code == 200
        assert listing.json()[0]["custom_status"] == "Escuchando musica"

    async def test_status_accepts_up_to_64_characters(self, client):
        beto = await _register(client, "Beto", "status_limit@test.com")
        text = "a" * MAX_STATUS_LENGTH

        response = await _update_profile(client, beto, text)

        assert response.status_code == 200
        assert response.json()["custom_status"] == text

    async def test_status_is_trimmed(self, client):
        beto = await _register(client, "Beto", "status_trim@test.com")

        response = await _update_profile(client, beto, "  Viendo series  ")

        assert response.status_code == 200
        assert response.json()["custom_status"] == "Viendo series"

    async def test_status_longer_than_64_characters_is_rejected(self, client):
        beto = await _register(client, "Beto", "status_too_long@test.com")

        response = await _update_profile(client, beto, "a" * (MAX_STATUS_LENGTH + 1))

        # discordia-users normaliza los errores de validacion como 400.
        assert response.status_code == 400


class TestCustomStatusCA2:
    """CA2: sin estado configurado no se muestra ningun texto."""

    async def test_new_user_has_no_custom_status(self, client):
        ana = await _register(client, "Ana", "status_empty_ana@test.com")
        beto = await _register(client, "Beto", "status_empty_beto@test.com")

        me = await client.get("/users/me", headers=_auth(beto))
        assert me.status_code == 200
        assert me.json()["custom_status"] is None

        profile = await client.get(
            f"/users/{beto['user']['id']}", headers=_auth(ana)
        )
        assert profile.status_code == 200
        assert profile.json()["custom_status"] is None

        listing = await client.get(
            "/users",
            headers=_auth(ana),
            params={"ids": beto["user"]["id"]},
        )
        assert listing.status_code == 200
        assert listing.json()[0]["custom_status"] is None


class TestCustomStatusCA3:
    """CA3: borrar el estado deja de mostrarse de inmediato."""

    async def test_null_removes_the_status_everywhere(self, client):
        ana = await _register(client, "Ana", "status_delete_ana@test.com")
        beto = await _register(client, "Beto", "status_delete_beto@test.com")
        await _update_profile(client, beto, "Estado temporal")

        response = await _update_profile(client, beto, None)
        assert response.status_code == 200
        assert response.json()["custom_status"] is None

        me = await client.get("/users/me", headers=_auth(beto))
        assert me.json()["custom_status"] is None

        profile = await client.get(
            f"/users/{beto['user']['id']}", headers=_auth(ana)
        )
        assert profile.json()["custom_status"] is None

        listing = await client.get(
            "/users",
            headers=_auth(ana),
            params={"ids": beto["user"]["id"]},
        )
        assert listing.json()[0]["custom_status"] is None

    async def test_empty_string_also_removes_the_status(self, client):
        beto = await _register(client, "Beto", "status_delete_empty@test.com")
        await _update_profile(client, beto, "Estado temporal")

        response = await _update_profile(client, beto, "")

        assert response.status_code == 200
        assert response.json()["custom_status"] is None

    async def test_whitespace_only_also_removes_the_status(self, client):
        beto = await _register(client, "Beto", "status_delete_spaces@test.com")
        await _update_profile(client, beto, "Estado temporal")

        response = await _update_profile(client, beto, "   ")

        assert response.status_code == 200
        assert response.json()["custom_status"] is None


class TestCustomStatusPrivacy:
    """El estado personalizado no agrega datos privados al contrato publico."""

    async def test_public_profile_keeps_private_fields_hidden(self, client):
        ana = await _register(client, "Ana", "status_privacy_ana@test.com")
        beto = await _register(client, "Beto", "status_privacy_beto@test.com")
        await _update_profile(client, beto, "Con estado")

        body = (
            await client.get(f"/users/{beto['user']['id']}", headers=_auth(ana))
        ).json()

        assert set(body) == {
            "id",
            "name",
            "avatar_url",
            "bio",
            "custom_status",
            "custom_status_emoji",
            "is_bot",
        }
        assert beto["user"]["email"] not in str(body)

    async def test_unknown_user_still_returns_profile_unavailable(self, client):
        ana = await _register(client, "Ana", "status_unknown@test.com")

        response = await client.get(f"/users/{uuid.uuid4()}", headers=_auth(ana))

        assert response.status_code == 404
