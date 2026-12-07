"""Dossier HTTP contract with real PostgreSQL and Redis in the test environment."""
import uuid
from sqlalchemy import select
from app.core.security import create_access_token
from app.models.models import User


async def test_dossier_preserves_account_history(client, db_session):
    staff_session = (await client.post('/auth/register', json={
        'name': 'Dossier Staff', 'email': 'dossier_staff@example.com', 'password': 'Abcdefg1',
    })).json()
    target = (await client.post('/auth/register', json={
        'name': 'Dossier Target', 'email': 'dossier_target@example.com', 'password': 'Abcdefg1',
    })).json()
    staff_id = staff_session['user']['id']
    staff = (await db_session.execute(select(User).where(User.id == uuid.UUID(staff_id)))).scalar_one()
    staff.role = 'staff'
    await db_session.commit()
    headers = {'Authorization': f'Bearer {create_access_token(staff_id, "staff")}'}
    user_id = target['user']['id']
    path = f'/admin/users/{user_id}/dossier'
    names_path = '/admin/users/names'
    assert (await client.get(names_path, params={'ids': user_id})).status_code == 401
    assert (await client.get(names_path, params={'ids': user_id}, headers={
        'Authorization': f'Bearer {target["access_token"]}',
    })).status_code == 403
    assert (await client.get(names_path, params={'ids': 'not-a-uuid'}, headers=headers)).status_code == 400
    assert (await client.get(names_path, headers=headers)).status_code == 400
    assert (await client.get(names_path, params=[('ids', str(uuid.uuid4())) for _ in range(101)], headers=headers)).status_code == 400
    assert (await client.get(path)).status_code == 401
    assert (await client.get(path, headers={'Authorization': f'Bearer {target["access_token"]}'})).status_code == 403
    assert (await client.get(f'/admin/users/{uuid.uuid4()}/dossier', headers=headers)).status_code == 404
    before = await client.get(path, headers=headers)
    assert before.status_code == 200
    assert before.headers['cache-control'] == 'private, no-store'
    assert before.json()['user']['status'] == 'active'
    assert before.json()['recent_sessions']
    assert 'password_hash' not in before.json()['user']

    suspension = await client.post(f'/admin/users/{user_id}/suspend', headers=headers, json={'reason': 'Investigation'})
    assert suspension.status_code == 200
    names = await client.get(names_path, headers=headers, params=[
        ('ids', user_id), ('ids', staff_id), ('ids', user_id), ('ids', str(uuid.uuid4())),
    ])
    assert names.status_code == 200
    assert names.headers['cache-control'] == 'private, no-store'
    assert {item['id']: item['name'] for item in names.json()} == {
        staff_id: 'Dossier Staff', user_id: 'Dossier Target',
    }
    assert len(names.json()) == 2
    assert all(set(item) == {'id', 'name'} for item in names.json())
    reactivation = await client.post(f'/admin/users/{user_id}/reactivate', headers=headers)
    assert reactivation.status_code == 200
    after = await client.get(path, headers=headers)
    assert after.status_code == 200
    dossier = after.json()
    assert dossier['user']['status'] == 'active'
    assert [item['action'] for item in dossier['moderation_actions']] == ['ACCOUNT_REACTIVATED', 'ACCOUNT_SUSPENDED']
    assert dossier['moderation_actions'][1]['reason'] == 'Investigation'
    assert all(item['actor_id'] == staff_id for item in dossier['moderation_actions'])
    assert len(dossier['recent_sessions']) == 1
