VALID_PASSWORD = "Abcdefg1"
MAX_EMOJI_LENGTH = 32


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


async def _update_profile(
    client, session, *, custom_status=None, custom_status_emoji=None, name="Beto Gomez"
):
    return await client.put(
        "/users/me",
        headers=_auth(session),
        json={
            "name": name,
            "bio": None,
            "avatar_url": None,
            "custom_status": custom_status,
            "custom_status_emoji": custom_status_emoji,
        },
    )


class TestCustomStatusEmojiCA1:
    """CA1: el emoji se guarda junto al texto y se ve en perfil y listas."""

    async def test_saved_emoji_is_returned_everywhere(self, client):
        ana = await _register(client, "Ana", "emoji_ana@test.com")
        beto = await _register(client, "Beto", "emoji_beto@test.com")

        response = await _update_profile(
            client, beto, custom_status="Programando", custom_status_emoji="💻"
        )

        assert response.status_code == 200
        assert response.json()["custom_status_emoji"] == "💻"

        me = await client.get("/users/me", headers=_auth(beto))
        assert me.json()["custom_status_emoji"] == "💻"

        profile = await client.get(
            f"/users/{beto['user']['id']}", headers=_auth(ana)
        )
        assert profile.json()["custom_status_emoji"] == "💻"

        listing = await client.get(
            "/users",
            headers=_auth(ana),
            params={"ids": beto["user"]["id"]},
        )
        assert listing.json()[0]["custom_status_emoji"] == "💻"

    async def test_emoji_only_status_is_allowed(self, client):
        beto = await _register(client, "Beto", "emoji_only@test.com")

        response = await _update_profile(client, beto, custom_status_emoji="🔥")

        assert response.status_code == 200
        body = response.json()
        assert body["custom_status"] is None
        assert body["custom_status_emoji"] == "🔥"

    async def test_complex_emoji_sequences_are_accepted(self, client):
        beto = await _register(client, "Beto", "emoji_zwj@test.com")
        emoji = "👨‍👩‍👧‍👦"

        response = await _update_profile(
            client, beto, custom_status="En familia", custom_status_emoji=emoji
        )

        assert response.status_code == 200
        assert response.json()["custom_status_emoji"] == emoji

    async def test_emoji_is_trimmed(self, client):
        beto = await _register(client, "Beto", "emoji_trim@test.com")

        response = await _update_profile(
            client, beto, custom_status="Vibrando", custom_status_emoji="  🎧  "
        )

        assert response.status_code == 200
        assert response.json()["custom_status_emoji"] == "🎧"

    async def test_emoji_longer_than_32_characters_is_rejected(self, client):
        beto = await _register(client, "Beto", "emoji_too_long@test.com")

        response = await _update_profile(
            client,
            beto,
            custom_status="Estado",
            custom_status_emoji="a" * (MAX_EMOJI_LENGTH + 1),
        )

        assert response.status_code == 400


class TestCustomStatusEmojiCA2:
    """CA2: sin emoji configurado la respuesta trae null."""

    async def test_new_user_has_no_status_emoji(self, client):
        ana = await _register(client, "Ana", "emoji_empty_ana@test.com")
        beto = await _register(client, "Beto", "emoji_empty_beto@test.com")

        me = await client.get("/users/me", headers=_auth(beto))
        assert me.json()["custom_status_emoji"] is None

        profile = await client.get(
            f"/users/{beto['user']['id']}", headers=_auth(ana)
        )
        assert profile.json()["custom_status_emoji"] is None

        listing = await client.get(
            "/users",
            headers=_auth(ana),
            params={"ids": beto["user"]["id"]},
        )
        assert listing.json()[0]["custom_status_emoji"] is None

    async def test_empty_string_is_stored_as_null(self, client):
        beto = await _register(client, "Beto", "emoji_empty_string@test.com")

        response = await _update_profile(
            client, beto, custom_status="Solo texto", custom_status_emoji=""
        )

        assert response.status_code == 200
        assert response.json()["custom_status_emoji"] is None


class TestCustomStatusEmojiCA3:
    """CA3: quitar el emoji deja de mostrarse de inmediato."""

    async def test_null_removes_only_the_emoji(self, client):
        ana = await _register(client, "Ana", "emoji_delete_ana@test.com")
        beto = await _register(client, "Beto", "emoji_delete_beto@test.com")
        await _update_profile(
            client, beto, custom_status="Programando", custom_status_emoji="💻"
        )

        response = await _update_profile(
            client, beto, custom_status="Programando", custom_status_emoji=None
        )

        assert response.status_code == 200
        body = response.json()
        assert body["custom_status_emoji"] is None
        # El texto sigue: el cliente eligio borrar solo el emoji.
        assert body["custom_status"] == "Programando"

        profile = await client.get(
            f"/users/{beto['user']['id']}", headers=_auth(ana)
        )
        assert profile.json()["custom_status_emoji"] is None

    async def test_clear_both_deletes_the_whole_status(self, client):
        ana = await _register(client, "Ana", "emoji_clear_ana@test.com")
        beto = await _register(client, "Beto", "emoji_clear_beto@test.com")
        await _update_profile(
            client, beto, custom_status="Programando", custom_status_emoji="💻"
        )

        response = await _update_profile(
            client, beto, custom_status=None, custom_status_emoji=None
        )

        assert response.status_code == 200
        body = response.json()
        assert body["custom_status"] is None
        assert body["custom_status_emoji"] is None

        me = await client.get("/users/me", headers=_auth(beto))
        assert me.json()["custom_status"] is None
        assert me.json()["custom_status_emoji"] is None

        listing = await client.get(
            "/users",
            headers=_auth(ana),
            params={"ids": beto["user"]["id"]},
        )
        assert listing.json()[0]["custom_status"] is None
        assert listing.json()[0]["custom_status_emoji"] is None
