import uuid
from datetime import datetime, timezone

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


async def _make_staff(client, db_session, name, email):
    """Registra un usuario, le pone rol staff en la DB y firma un access
    token con ese rol (el endpoint lee el rol del JWT, no de la fila)."""
    session = await _register(client, name, email)
    user_id = uuid.UUID(session["user"]["id"])

    user = (
        (await db_session.execute(select(User).where(User.id == user_id)))
        .scalars()
        .first()
    )
    user.role = "staff"
    await db_session.commit()

    token = create_access_token(str(user_id), "staff")
    return {"Authorization": f"Bearer {token}"}


async def _set_status(db_session, user_id, status):
    user = (
        (await db_session.execute(select(User).where(User.id == uuid.UUID(user_id))))
        .scalars()
        .first()
    )
    user.status = status
    if status == "suspended":
        user.suspended_at = datetime.now(timezone.utc)
    await db_session.commit()


class TestAdminUsersAcceso:
    async def test_sin_token_responde_401(self, client):
        response = await client.get("/admin/users")

        assert response.status_code == 401

    async def test_access_token_de_usuario_normal_responde_403(self, client):
        session = await _register(client, "Mora Vera", "admin_norm@test.com")

        response = await client.get("/admin/users", headers=_auth(session))

        assert response.status_code == 403
        assert response.json()["detail"] == "Se requiere rol de staff."

    async def test_staff_recibe_el_listado(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Uno", "admin_staff@test.com"
        )
        await _register(client, "Otro User", "admin_otro@test.com")

        response = await client.get("/admin/users", headers=headers)

        assert response.status_code == 200
        body = response.json()
        emails = {user["email"] for user in body["data"]}
        assert emails == {"admin_staff@test.com", "admin_otro@test.com"}
        assert body["total"] == 2

    async def test_las_filas_traen_el_contrato_completo_sin_password(
        self, client, db_session
    ):
        headers = await _make_staff(
            client, db_session, "Staff Dos", "admin_shape@test.com"
        )

        response = await client.get("/admin/users", headers=headers)

        assert response.status_code == 200
        rows = response.json()["data"]
        assert len(rows) == 1
        assert set(rows[0].keys()) == {
            "id",
            "name",
            "email",
            "role",
            "status",
            "created_at",
        }
        assert rows[0]["status"] == "active"
        assert rows[0]["role"] == "staff"


class TestBusquedaPorEmailONombre:
    async def test_coincide_con_el_nombre_parcial_y_sin_importar_mayusculas(
        self, client, db_session
    ):
        headers = await _make_staff(
            client, db_session, "Staff Bus", "ca_staff@test.com"
        )
        await _register(client, "Ana Perez", "ca_ana@test.com")
        await _register(client, "Beto Gomez", "ca_beto@test.com")

        for term in ("ana", "ANA", "perez", "Ana Perez"):
            response = await client.get(
                "/admin/users", headers=headers, params={"q": term}
            )
            assert response.status_code == 200
            assert [u["email"] for u in response.json()["data"]] == ["ca_ana@test.com"]

    async def test_coincide_con_el_email_parcial(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Mail", "mail_staff@test.com"
        )
        await _register(client, "Ana Perez", "mail_ana@test.com")
        await _register(client, "Anibal Sosa", "otro_anibal@test.com")

        response = await client.get(
            "/admin/users", headers=headers, params={"q": "mail_ana"}
        )

        assert response.status_code == 200
        assert [u["email"] for u in response.json()["data"]] == ["mail_ana@test.com"]

    async def test_sin_coincidencias_devuelve_lista_vacia_y_total_cero(
        self, client, db_session
    ):
        headers = await _make_staff(
            client, db_session, "Staff Vacia", "empty_staff@test.com"
        )

        response = await client.get(
            "/admin/users", headers=headers, params={"q": "zzz-no-existe"}
        )

        assert response.status_code == 200
        assert response.json() == {"data": [], "nextCursor": None, "total": 0}

    async def test_los_comodines_de_like_se_buscan_literal(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Comodin", "like_staff@test.com"
        )
        await _register(client, "Zeta Comodin", "like_a@test.com")
        await _register(client, "Otros Users", "likeza@test.com")

        response = await client.get(
            "/admin/users", headers=headers, params={"q": "like_a"}
        )

        assert [u["email"] for u in response.json()["data"]] == ["like_a@test.com"]

    async def test_un_porcentaje_en_el_termino_no_devuelve_todo(
        self, client, db_session
    ):
        headers = await _make_staff(
            client, db_session, "Staff Pct", "pct_staff@test.com"
        )
        await _register(client, "Descuento 100%", "pct_promo@test.com")
        await _register(client, "Sin Descuento", "pct_otro@test.com")

        response = await client.get(
            "/admin/users", headers=headers, params={"q": "100%"}
        )

        assert [u["name"] for u in response.json()["data"]] == ["Descuento 100%"]
        assert response.json()["total"] == 1


class TestFiltroPorEstado:
    async def test_status_active_devuelve_solo_activos(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Activo", "st_staff@test.com"
        )
        activo = await _register(client, "Activa Uno", "st_activo@test.com")
        suspendido = await _register(client, "Suspendida Una", "st_suspendido@test.com")
        await _set_status(db_session, suspendido["user"]["id"], "suspended")

        response = await client.get(
            "/admin/users", headers=headers, params={"status": "active"}
        )

        assert response.status_code == 200
        body = response.json()
        assert {u["email"] for u in body["data"]} == {
            "st_staff@test.com",
            "st_activo@test.com",
        }
        assert body["total"] == 2
        assert all(u["status"] == "active" for u in body["data"])
        assert activo["user"]["id"] in {u["id"] for u in body["data"]}

    async def test_status_suspended_devuelve_solo_suspendidos(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Suspende", "su_staff@test.com"
        )
        suspendido = await _register(client, "Suspendida Dos", "su_suspendido@test.com")
        await _register(client, "Activa Dos", "su_activo@test.com")
        await _set_status(db_session, suspendido["user"]["id"], "suspended")

        response = await client.get(
            "/admin/users", headers=headers, params={"status": "suspended"}
        )

        assert response.status_code == 200
        body = response.json()
        assert [u["email"] for u in body["data"]] == ["su_suspendido@test.com"]
        assert body["total"] == 1

    async def test_combina_estado_con_busqueda(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Combo", "cb_staff@test.com"
        )
        await _register(client, "Combo Activa", "cb_ana@test.com")
        suspendida = await _register(client, "Combo Suspendida", "cb_beto@test.com")
        await _set_status(db_session, suspendida["user"]["id"], "suspended")

        response = await client.get(
            "/admin/users",
            headers=headers,
            params={"q": "combo", "status": "suspended"},
        )

        assert response.status_code == 200
        body = response.json()
        assert [u["email"] for u in body["data"]] == ["cb_beto@test.com"]
        assert body["total"] == 1

    async def test_estado_invalido_responde_400(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Estado", "es_staff@test.com"
        )

        response = await client.get(
            "/admin/users", headers=headers, params={"status": "banned"}
        )

        assert response.status_code == 400
        assert response.json()["status"] == 400


class TestPaginacion:
    async def test_el_cursor_recorre_todo_sin_duplicados_ni_huecos(
        self, client, db_session
    ):
        headers = await _make_staff(
            client, db_session, "Staff Pagina", "page_staff@test.com"
        )
        for indice in range(3):
            await _register(client, f"Page {indice}", f"page_{indice}@test.com")

        # Referencia sin paginar: el filtro q=page_ alcanza a los 3 users y al staff.
        completa = await client.get(
            "/admin/users", headers=headers, params={"q": "page_"}
        )
        assert completa.status_code == 200
        cuerpo = completa.json()
        assert cuerpo["total"] == 4
        assert cuerpo["nextCursor"] is None
        esperados = {user["id"] for user in cuerpo["data"]}
        assert len(esperados) == 4

        vistas = []
        cursor = None
        for _ in range(10):
            params = {"q": "page_", "limit": 1}
            if cursor:
                params["cursor"] = cursor
            response = await client.get("/admin/users", headers=headers, params=params)
            assert response.status_code == 200
            body = response.json()
            assert body["total"] == 4
            vistas.extend(user["id"] for user in body["data"])
            cursor = body["nextCursor"]
            if not cursor:
                break

        assert cursor is None
        assert len(vistas) == len(set(vistas)) == 4
        assert set(vistas) == esperados

    async def test_el_total_no_depende_del_cursor(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Total", "tot_staff@test.com"
        )
        await _register(client, "Total Uno", "tot_1@test.com")

        primera = await client.get(
            "/admin/users", headers=headers, params={"q": "tot_", "limit": 1}
        )
        body1 = primera.json()
        assert body1["total"] == 2
        assert body1["nextCursor"]

        segunda = await client.get(
            "/admin/users",
            headers=headers,
            params={"q": "tot_", "limit": 1, "cursor": body1["nextCursor"]},
        )
        body2 = segunda.json()
        assert body2["total"] == 2
        assert body2["nextCursor"] is None

    async def test_cursor_basura_responde_400(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Cursor", "cur_staff@test.com"
        )

        response = await client.get(
            "/admin/users", headers=headers, params={"cursor": "no-es-un-cursor"}
        )

        assert response.status_code == 400
        assert response.json()["status"] == 400


class TestParametrosInvalidos:
    async def test_limit_cero_responde_400(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Limit", "lim_staff@test.com"
        )

        response = await client.get(
            "/admin/users", headers=headers, params={"limit": 0}
        )

        assert response.status_code == 400

    async def test_limit_mayor_al_maximo_responde_400(self, client, db_session):
        headers = await _make_staff(
            client, db_session, "Staff Limit 2", "lim2_staff@test.com"
        )

        response = await client.get(
            "/admin/users", headers=headers, params={"limit": 101}
        )

        assert response.status_code == 400

    async def test_q_vacio_responde_400(self, client, db_session):
        headers = await _make_staff(client, db_session, "Staff Q", "q_staff@test.com")

        response = await client.get("/admin/users", headers=headers, params={"q": ""})

        assert response.status_code == 400
