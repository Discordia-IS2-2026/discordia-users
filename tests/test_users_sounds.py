VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


class TestSounds:
    async def test_new_accounts_use_thunderstruck_and_pikmin(self, client):
        ana = await _register(client, "Ana", "sounds_default@test.com")

        me = await client.get("/users/me", headers=_auth(ana))

        assert me.status_code == 200
        assert me.json()["sounds"] == {
            "call_ringtone": "thunderstruck",
            "call_ringtone_start": 0,
            "message_sound": "pikmin",
        }

    async def test_chosen_sounds_and_start_are_saved_in_the_account(self, client):
        ana = await _register(client, "Ana", "sounds_choose@test.com")

        response = await client.put(
            "/users/me/sounds",
            headers=_auth(ana),
            json={
                "call_ringtone": "back-in-black",
                "call_ringtone_start": 42,
                "message_sound": "level-up",
            },
        )

        assert response.status_code == 200
        assert response.json() == {
            "call_ringtone": "back-in-black",
            "call_ringtone_start": 42,
            "message_sound": "level-up",
        }
        me = await client.get("/users/me", headers=_auth(ana))
        assert me.json()["sounds"]["call_ringtone_start"] == 42

    async def test_editing_the_profile_keeps_the_sounds(self, client):
        ana = await _register(client, "Ana", "sounds_profile@test.com")
        await client.put(
            "/users/me/sounds",
            headers=_auth(ana),
            json={"call_ringtone": "ride", "call_ringtone_start": 10, "message_sound": "spin"},
        )

        await client.put("/users/me", headers=_auth(ana), json={"name": "Ana María"})

        me = await client.get("/users/me", headers=_auth(ana))
        assert me.json()["sounds"] == {
            "call_ringtone": "ride",
            "call_ringtone_start": 10,
            "message_sound": "spin",
        }

    async def test_invalid_ids_and_starts_are_rejected(self, client):
        ana = await _register(client, "Ana", "sounds_invalid@test.com")

        for body in (
            {"call_ringtone": "Back In Black", "message_sound": "pikmin"},
            {"call_ringtone": "../x", "message_sound": "pikmin"},
            {"call_ringtone": "ride", "message_sound": ""},
            {"call_ringtone": "ride", "call_ringtone_start": -1, "message_sound": "pikmin"},
            {"call_ringtone": "ride", "call_ringtone_start": 3601, "message_sound": "pikmin"},
            {"call_ringtone": "ride"},
        ):
            response = await client.put("/users/me/sounds", headers=_auth(ana), json=body)
            assert response.status_code == 400, body

        me = await client.get("/users/me", headers=_auth(ana))
        assert me.json()["sounds"]["call_ringtone"] == "thunderstruck"

    async def test_requires_a_session(self, client):
        response = await client.put(
            "/users/me/sounds", json={"call_ringtone": "ride", "message_sound": "spin"}
        )

        assert response.status_code in (401, 403)

    async def test_sounds_are_not_in_public_profiles(self, client):
        ana = await _register(client, "Ana", "sounds_public@test.com")
        beto = await _register(client, "Beto", "sounds_public_b@test.com")

        public = await client.get(f"/users/{ana['user']['id']}", headers=_auth(beto))

        assert public.status_code == 200
        assert "sounds" not in public.json()
