VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


class TestAppearance:
    async def test_new_accounts_use_the_default_theme(self, client):
        ana = await _register(client, "Ana", "appearance_default@test.com")

        me = await client.get("/users/me", headers=_auth(ana))

        assert me.status_code == 200
        assert me.json()["appearance"] == {
            "theme": "default",
            "custom_accent": None,
            "custom_background": None,
        }

    async def test_choosing_a_preset_is_saved_in_the_account(self, client):
        ana = await _register(client, "Ana", "appearance_preset@test.com")

        response = await client.put(
            "/users/me/appearance", headers=_auth(ana), json={"theme": "synthwave"}
        )

        assert response.status_code == 200
        assert response.json()["theme"] == "synthwave"
        me = await client.get("/users/me", headers=_auth(ana))
        assert me.json()["appearance"]["theme"] == "synthwave"

    async def test_custom_theme_stores_both_colors_and_survives_switching_presets(
        self, client
    ):
        ana = await _register(client, "Ana", "appearance_custom@test.com")

        custom = await client.put(
            "/users/me/appearance",
            headers=_auth(ana),
            json={"theme": "custom", "custom_accent": "#FF00AA", "custom_background": "#101010"},
        )
        assert custom.status_code == 200
        assert custom.json() == {
            "theme": "custom",
            "custom_accent": "#ff00aa",
            "custom_background": "#101010",
        }

        preset = await client.put(
            "/users/me/appearance", headers=_auth(ana), json={"theme": "neon"}
        )
        assert preset.json() == {
            "theme": "neon",
            "custom_accent": "#ff00aa",
            "custom_background": "#101010",
        }

    async def test_custom_theme_requires_both_colors(self, client):
        ana = await _register(client, "Ana", "appearance_missing@test.com")

        response = await client.put(
            "/users/me/appearance",
            headers=_auth(ana),
            json={"theme": "custom", "custom_accent": "#ff00aa"},
        )

        assert response.status_code == 400
        assert "color de acento y uno de fondo" in response.json()["detail"]

    async def test_rejects_unknown_themes_and_invalid_colors(self, client):
        ana = await _register(client, "Ana", "appearance_invalid@test.com")

        unknown = await client.put(
            "/users/me/appearance", headers=_auth(ana), json={"theme": "matrix"}
        )
        bad_color = await client.put(
            "/users/me/appearance",
            headers=_auth(ana),
            json={"theme": "custom", "custom_accent": "red", "custom_background": "#000000"},
        )

        assert unknown.status_code == 400
        assert bad_color.status_code == 400

    async def test_editing_the_profile_keeps_the_theme(self, client):
        ana = await _register(client, "Ana", "appearance_profile@test.com")
        await client.put(
            "/users/me/appearance", headers=_auth(ana), json={"theme": "spooky"}
        )

        updated = await client.put(
            "/users/me",
            headers=_auth(ana),
            json={"name": "Ana Maria", "bio": None, "avatar_url": None},
        )

        assert updated.status_code == 200
        assert updated.json()["appearance"]["theme"] == "spooky"

    async def test_requires_authentication(self, client):
        response = await client.put("/users/me/appearance", json={"theme": "neon"})

        assert response.status_code in (401, 403)
