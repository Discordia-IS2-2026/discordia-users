"""Run without infrastructure: python -m unittest discover -s tests/unit -v."""
import uuid
import unittest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

from dotenv import load_dotenv

load_dotenv(".env.ci")

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from app.api.admin_users import router_admin, suspend_user, reactivate_user
from app.core.exception_handler import invalid_token_handler, staff_only_handler, user_not_found_handler
from app.core.exceptions import InvalidTokenError, StaffOnlyError, UserNotFound
from app.core.security import create_access_token
from app.db.session import get_db
from app.models.models import User, UserRole, UserStatus
from app.schemas.users import SuspendUserRequest


class UserDossierTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.user_id = uuid.uuid4()
        self.staff_id = uuid.uuid4()
        self.now = datetime.now(timezone.utc)
        self.user = User(
            id=self.user_id, name="Ana", email="ana@example.com", role=UserRole.user,
            status=UserStatus.active, created_at=self.now, updated_at=self.now,
            password_hash="must-not-be-exposed",
        )
        self.db = MagicMock()
        self.db.get = AsyncMock(return_value=self.user)
        self.db.execute = AsyncMock()
        self.db.commit = AsyncMock()
        self.db.refresh = AsyncMock()
        self.actions = []

        def add(action):
            action.id = uuid.uuid4()
            self.actions.append(action)

        self.db.add.side_effect = add
        self.app = FastAPI()
        self.app.include_router(router_admin)
        self.app.add_exception_handler(InvalidTokenError, invalid_token_handler)
        self.app.add_exception_handler(StaffOnlyError, staff_only_handler)
        self.app.add_exception_handler(UserNotFound, user_not_found_handler)

        async def database():
            yield self.db

        self.app.dependency_overrides[get_db] = database
        self.revocation = patch("app.core.dependencies.is_session_revoked", new=AsyncMock(return_value=False))
        self.revocation.start()
        self.addCleanup(self.revocation.stop)
        self.client = AsyncClient(transport=ASGITransport(app=self.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    def headers(self, role="staff"):
        return {"Authorization": f"Bearer {create_access_token(str(self.staff_id), role)}"}

    def dossier_results(self, sessions=None):
        activity = MagicMock()
        activity.mappings.return_value.all.return_value = sessions or []
        actions = MagicMock()
        actions.scalars.return_value.all.return_value = self.actions
        self.db.execute.side_effect = [activity, actions]

    async def test_only_staff_can_read(self):
        path = f"/admin/users/{self.user_id}/dossier"
        self.assertEqual((await self.client.get(path)).status_code, 401)
        self.assertEqual((await self.client.get(path, headers=self.headers("user"))).status_code, 403)
        self.db.get.assert_not_awaited()
        self.db.execute.assert_not_awaited()

    async def test_missing_account_is_404(self):
        self.db.get.return_value = None
        result = await self.client.get(f"/admin/users/{self.user_id}/dossier", headers=self.headers())
        self.assertEqual(result.status_code, 404)
        self.db.execute.assert_not_awaited()

    async def test_account_and_activity_without_authentication_secrets(self):
        self.dossier_results([{"id": uuid.uuid4(), "occurred_at": self.now}])
        response = await self.client.get(f"/admin/users/{self.user_id}/dossier", headers=self.headers())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        data = response.json()
        self.assertEqual(data["user"]["id"], str(self.user_id))
        self.assertEqual(data["user"]["status"], "active")
        self.assertIn("created_at", data["user"])
        self.assertEqual(len(data["recent_sessions"]), 1)
        self.assertEqual(set(data["recent_sessions"][0]), {"id", "occurred_at"})
        self.assertNotIn("password_hash", data["user"])
        for call in self.db.execute.call_args_list:
            self.assertIn(self.user_id, call.args[0].compile().params.values())

    async def test_suspension_survives_reactivation_in_the_dossier(self):
        target = MagicMock()
        target.scalars.return_value.first.return_value = self.user
        tokens = MagicMock()
        tokens.scalars.return_value.all.return_value = []
        self.db.execute.side_effect = [target, tokens, target]
        with patch("app.api.admin_users.revoke_user_sessions", new=AsyncMock()):
            await suspend_user(self.user_id, SuspendUserRequest(reason="Acoso"), str(self.staff_id), self.db)
            await reactivate_user(self.user_id, str(self.staff_id), self.db)
        self.assertEqual(self.user.status, UserStatus.active)
        self.assertIsNone(self.user.suspended_reason)
        self.assertEqual([item.action for item in self.actions], ["ACCOUNT_SUSPENDED", "ACCOUNT_REACTIVATED"])
        self.assertEqual(self.actions[0].reason, "Acoso")
        self.assertTrue(all(item.actor_id == self.staff_id for item in self.actions))
        self.dossier_results()
        response = await self.client.get(f"/admin/users/{self.user_id}/dossier", headers=self.headers())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()["moderation_actions"]), 2)


if __name__ == "__main__":
    unittest.main()
