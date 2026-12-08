"""Account quotas, authorization and server-side entitlement regression tests."""
import asyncio
from datetime import timedelta
import unittest
from unittest.mock import AsyncMock, patch

import httpx
import mongomock
from fastapi import HTTPException
from jose import jwt
from test_account_deletion import AsyncCollection, server


class AccountAccessTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.database = mongomock.MongoClient().db
        for name in ('users', 'sessions', 'favourites', 'search_history', 'subscriptions', 'devices', 'device_quotas'):
            patcher = patch.object(server, name + '_collection', AsyncCollection(self.database[name]))
            patcher.start()
            self.addCleanup(patcher.stop)
        for name, value in [('REVENUECAT_SECRET_API_KEY', ''), ('GOOGLE_MAPS_API_KEY', 'test-key')]:
            patcher = patch.object(server, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.password = 'correct-password'
        self.user = {'id': 'account-1', 'email': 'one@example.com', 'is_anonymous': False,
                     'is_email_verified': True, 'search_count': 0, 'pro': False,
                     'password_hash': server.pwd_context.using(bcrypt__rounds=4).hash(self.password)}
        self.other = {**self.user, 'id': 'account-2', 'email': 'two@example.com'}
        self.database.users.insert_many([self.user, self.other])
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app), base_url='http://test')
        self.addAsyncCleanup(self.http.aclose)
        self.tokens = await server.issue_session(self.user)
        self.headers = {'Authorization': 'Bearer ' + self.tokens['access_token']}
        self.search = {'dish_name': 'pizza', 'latitude': 24.86, 'longitude': 67.01, 'radius_miles': 3}
        self.original_client = httpx.AsyncClient

    def mock_provider(self, *, entitlement=True, expired=False, cancelled=False, refund=False,
                      sandbox=False, failure=False, malformed=False, grace=False):
        expiry = server.utcnow() + timedelta(days=-1 if expired else 5)
        self.provider_calls = []
        async def handler(request):
            self.provider_calls.append(request)
            await asyncio.sleep(0)
            if 'revenuecat' in request.url.host:
                if failure:
                    return httpx.Response(503, json={})
                ent = {'product_identifier': 'dishfinder_anually_premium', 'expires_date': server.serialize(expiry)}
                if grace:
                    ent['grace_period_expires_date'] = server.serialize(server.utcnow() + timedelta(days=1))
                body = {'subscriber': {'entitlements': {'dishfinder_pro': ent} if entitlement else {},
                    'subscriptions': {'dishfinder_anually_premium': {
                        'is_sandbox': sandbox, 'expires_date': server.serialize(expiry), 'store': 'play_store',
                        'unsubscribe_detected_at': server.serialize(server.utcnow()) if cancelled else None,
                        'refunded_at': server.serialize(server.utcnow()) if refund else None}}}}
                return httpx.Response(200, json={'subscriber': []} if malformed else body)
            return httpx.Response(200, json={'status': 'OK', 'results': []})
        patcher = patch.object(server.httpx, 'AsyncClient', side_effect=lambda **kw: self.original_client(transport=httpx.MockTransport(handler), **kw))
        patcher.start()
        self.addCleanup(patcher.stop)

    async def search_request(self, headers=None):
        return await self.http.post('/api/search', headers=headers or self.headers, json=self.search)

    async def test_three_searches_then_blocked_after_login_refresh_and_new_device(self):
        self.mock_provider()
        for remaining in (2, 1, 0):
            result = await self.search_request()
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.json()['free_searches_remaining'], remaining)
        self.assertEqual((await self.search_request()).json()['detail']['code'], 'SEARCH_LIMIT_REACHED')
        await self.http.post('/api/auth/logout', headers=self.headers)
        login = await self.http.post('/api/auth/login', json={'email': self.user['email'], 'password': self.password})
        self.assertEqual(login.status_code, 200, login.text)
        self.assertEqual(login.json()['user']['search_count'], 3)
        refresh = await self.http.post('/api/auth/refresh', json={'refresh_token': login.json()['refresh_token']})
        self.assertEqual(refresh.status_code, 200, refresh.text)
        self.assertEqual(refresh.json()['user']['free_searches_remaining'], 0)
        device = await self.http.post('/api/auth/device', json={'platform': 'ios'})
        login = await self.http.post('/api/auth/login', headers={'X-Device-Token': device.json()['device_token']}, json={'email': self.user['email'], 'password': self.password})
        result = await self.search_request({'Authorization': 'Bearer ' + login.json()['access_token']})
        self.assertEqual(result.status_code, 403)
        # A second account on the same installation still owns three credits.
        tokens = await server.issue_session(self.other)
        self.assertEqual((await self.search_request({'Authorization': 'Bearer ' + tokens['access_token']})).status_code, 200)

    async def test_concurrent_search_requests_return_at_most_three_results(self):
        self.mock_provider()
        replies = await asyncio.gather(*(self.search_request() for _ in range(10)))
        self.assertEqual(sum(r.status_code == 200 for r in replies), 3)
        self.assertEqual(sum(r.status_code == 403 for r in replies), 7)
        self.assertEqual(self.database.users.find_one({'id': self.user['id']})['search_count'], 3)

    async def test_missing_invalid_expired_revoked_and_wrong_token_types(self):
        for token in ('invalid', self.tokens['refresh_token'], jwt.encode({'sub': self.user['id'], 'exp': server.utcnow() - timedelta(seconds=1)}, server.JWT_SECRET)):
            result = await self.http.get('/api/users/me', headers={'Authorization': 'Bearer ' + token})
            self.assertEqual(result.status_code, 401)
        for path in ('/api/users/me', '/api/favourites/me', '/api/search-history/me', '/api/subscriptions/status/me', '/api/users/profile-picture/012345678901234567890123'):
            self.assertEqual((await self.http.get(path)).status_code, 401, path)
        self.database.sessions.update_many({}, {'$set': {'revoked_at': server.utcnow()}})
        self.assertEqual((await self.http.get('/api/users/me', headers=self.headers)).status_code, 401)

    async def test_guest_creation_tokens_and_refresh_blocked(self):
        for path in ('/api/auth/anonymous', '/api/users'):
            result = await self.http.post(path, json={})
            self.assertEqual(result.status_code, 403)
        guest = {'id': 'guest', 'is_anonymous': True, 'search_count': 0}
        self.database.users.insert_one(guest)
        tokens = await server.issue_session(guest)
        self.assertEqual((await self.http.get('/api/users/me', headers={'Authorization': 'Bearer ' + tokens['access_token']})).status_code, 403)
        self.assertEqual((await self.http.post('/api/auth/refresh', json={'refresh_token': tokens['refresh_token']})).status_code, 403)

    async def test_unverified_can_inspect_but_cannot_search(self):
        self.database.users.update_one({'id': self.user['id']}, {'$set': {'is_email_verified': False}})
        self.assertEqual((await self.http.get('/api/auth/me', headers=self.headers)).status_code, 200)
        self.assertEqual((await self.search_request()).json()['detail']['code'], 'EMAIL_NOT_VERIFIED')

    async def test_registration_always_starts_with_three_account_credits(self):
        self.database.device_quotas.insert_one({'_id': 'old', 'search_count': 3})
        with patch.object(server, 'deliver_verification_email', new=AsyncMock()):
            result = await self.http.post('/api/auth/register', headers={'Authorization': 'Bearer obsolete-guest-token'}, json={'email': 'new@example.com', 'password': self.password})
        self.assertEqual(result.status_code, 201, result.text)
        self.assertEqual(result.json()['user']['search_count'], 0)
        self.assertEqual(result.json()['user']['free_searches_remaining'], 3)
        account = self.database.users.find_one({'email': 'new@example.com'})
        self.assertEqual(account['search_count'], 0)
        self.assertNotIn('password_hash', result.json()['user'])

    async def test_legacy_usage_initialized_once_without_device_counts(self):
        self.database.users.update_one({'id': self.user['id']}, {'$unset': {'search_count': ''}})
        self.database.search_history.insert_many([{'id': str(i), 'user_id': self.user['id']} for i in range(2)])
        result = await self.http.get('/api/users/me', headers=self.headers)
        self.assertEqual(result.json()['search_count'], 2)
        await self.http.delete('/api/search-history/me', headers=self.headers)
        self.assertEqual((await self.http.get('/api/users/me', headers=self.headers)).json()['search_count'], 2)

    async def test_favourites_history_profile_picture_are_owner_scoped(self):
        for path in ('/api/users/account-2', '/api/favourites/account-2', '/api/search-history/account-2', '/api/subscriptions/status/account-2'):
            self.assertEqual((await self.http.get(path, headers=self.headers)).status_code, 403)
        item = {'place_id': 'place', 'name': 'Cafe', 'address': 'Street', 'latitude': 0, 'longitude': 0}
        for _ in range(2):
            self.assertEqual((await self.http.post('/api/favourites', headers=self.headers, json=item)).status_code, 200)
        self.assertEqual(len((await self.http.get('/api/favourites/me', headers=self.headers)).json()['favourites']), 1)
        self.database.search_history.insert_many([{'id': 'other-history', 'user_id': 'account-2', 'timestamp': server.utcnow()}, {'id': 'my-history', 'user_id': 'account-1', 'timestamp': server.utcnow()}])
        history = await self.http.get('/api/search-history/me', headers=self.headers)
        self.assertEqual([h['id'] for h in history.json()['history']], ['my-history'])
        self.assertEqual((await self.http.delete('/api/search-history/me/other-history', headers=self.headers)).status_code, 404)
        self.assertEqual((await self.http.delete('/api/favourites/account-2/place', headers=self.headers)).status_code, 403)
        self.assertEqual((await self.http.get('/api/users/profile-picture/012345678901234567890123', headers=self.headers)).status_code, 404)
        self.assertEqual((await self.http.delete('/api/favourites/me/place', headers=self.headers)).status_code, 200)
        await self.http.delete('/api/search-history/me', headers=self.headers)
        self.assertEqual(self.database.search_history.count_documents({'user_id': 'account-2'}), 1)

    async def test_failed_or_invalid_search_does_not_spend_credit(self):
        with patch.object(server, 'GOOGLE_MAPS_API_KEY', ''):
            self.assertEqual((await self.search_request()).status_code, 503)
        invalid = await self.http.post('/api/search', headers=self.headers, json={**self.search, 'latitude': 999})
        self.assertEqual(invalid.status_code, 422)
        async def failure(request):
            return httpx.Response(500)
        with patch.object(server.httpx, 'AsyncClient', side_effect=lambda **kw: self.original_client(transport=httpx.MockTransport(failure), **kw)):
            self.assertEqual((await self.search_request()).status_code, 502)
        self.assertEqual(self.database.users.find_one({'id': 'account-1'})['search_count'], 0)

    async def test_forged_client_pro_state_is_ignored(self):
        self.mock_provider(entitlement=False)
        with patch.object(server, 'REVENUECAT_SECRET_API_KEY', 'server-secret'):
            result = await self.http.post('/api/subscriptions/sync', headers=self.headers, json={'entitlement_identifier': 'dishfinder_pro', 'active': True, 'plan': 'annual', 'expires_at': '2099-01-01T00:00:00Z'})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertFalse(result.json()['pro'])
        self.assertIn('/subscribers/account-1', str(self.provider_calls[0].url))
        self.assertEqual(self.provider_calls[0].headers['Authorization'], 'Bearer server-secret')

    async def test_verified_cancelled_subscription_keeps_access_until_expiry(self):
        self.mock_provider(cancelled=True)
        with patch.object(server, 'REVENUECAT_SECRET_API_KEY', 'server-secret'):
            for _ in range(5):
                result = await self.search_request()
                self.assertEqual(result.status_code, 200, result.text)
                self.assertEqual(result.json()['searches_remaining'], 'unlimited')
            status = await self.http.get('/api/subscriptions/status/me', headers=self.headers)
        self.assertTrue(status.json()['pro'])
        self.assertFalse(status.json()['will_renew'])
        self.assertEqual(status.json()['subscription_type'], 'annual')
        self.assertEqual(self.database.users.find_one({'id': 'account-1'})['search_count'], 0)

    async def test_expired_refunded_and_sandbox_subscriptions_do_not_grant_pro(self):
        for options in ({'expired': True}, {'refund': True}, {'sandbox': True}):
            with self.subTest(options=options):
                self.mock_provider(**options)
                self.database.users.update_one({'id': 'account-1'}, {'$set': {'search_count': 3}})
                with patch.object(server, 'REVENUECAT_SECRET_API_KEY', 'server-secret'):
                    result = await self.search_request()
                self.assertEqual(result.status_code, 403, result.text)
                self.assertFalse(result.json()['detail']['pro'])

    async def test_expiry_is_rechecked_even_after_previous_verified_grant(self):
        self.mock_provider(expired=True)
        self.database.users.update_one({'id': 'account-1'}, {'$set': {'pro': True, 'subscription_verified_at': server.utcnow(), 'pro_expires_at': server.utcnow() + timedelta(days=20), 'search_count': 3}})
        with patch.object(server, 'REVENUECAT_SECRET_API_KEY', 'server-secret'):
            self.assertEqual((await self.search_request()).status_code, 403)

    async def test_provider_failure_and_malformed_response_fail_closed(self):
        for options in ({'failure': True}, {'malformed': True}):
            self.mock_provider(**options)
            with patch.object(server, 'REVENUECAT_SECRET_API_KEY', 'server-secret'):
                result = await self.search_request()
            self.assertEqual(result.status_code, 503, result.text)
            self.assertEqual(self.database.users.find_one({'id': 'account-1'})['search_count'], 0)

    async def test_grace_period_uses_verified_provider_expiration(self):
        self.mock_provider(expired=True, grace=True)
        with patch.object(server, 'REVENUECAT_SECRET_API_KEY', 'server-secret'):
            result = await self.search_request()
        self.assertEqual(result.status_code, 200)
        self.assertTrue(result.json()['pro'])

    async def test_missing_server_key_cannot_use_old_client_grant(self):
        self.database.users.update_one({'id': 'account-1'}, {'$set': {'pro': True}})
        self.assertEqual((await self.search_request()).status_code, 503)
        self.assertFalse((await self.http.get('/api/users/me', headers=self.headers)).json()['pro'])

    async def test_refresh_rotation_is_single_use(self):
        body = {'refresh_token': self.tokens['refresh_token']}
        self.assertEqual((await self.http.post('/api/auth/refresh', json=body)).status_code, 200)
        self.assertEqual((await self.http.post('/api/auth/refresh', json=body)).status_code, 401)

    async def test_policy_pages_public_and_account_based(self):
        for path in ('/terms-of-use', '/api/terms-of-use', '/terms-of-service', '/privacy-policy', '/api/privacy-policy'):
            response = await self.http.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertIn('Apple App Store', response.text)
            self.assertNotIn('Android', response.text)
            self.assertNotIn('Google Play', response.text)
            self.assertIn('Google Maps', response.text)
            self.assertIn('account', response.text)
            self.assertIn('three free', response.text)
            self.assertNotIn('shared across guest sessions', response.text)

    async def test_sync_preserves_display_metadata_without_trusting_access_fields(self):
        self.mock_provider()
        body = {'entitlement_identifier': 'dishfinder_pro', 'active': False, 'plan': 'free',
                'expires_at': '2000-01-01T00:00:00Z', 'price_display': '$29.99',
                'price_amount': 29.99, 'price_currency': 'usd', 'pending_plan': 'monthly',
                'pending_product_identifier': 'monthly-product',
                'pending_activation_at': server.serialize(server.utcnow() + timedelta(days=5))}
        with patch.object(server, 'REVENUECAT_SECRET_API_KEY', 'server-secret'):
            result = await self.http.post('/api/subscriptions/sync', headers=self.headers, json=body)
            self.assertEqual(result.status_code, 200, result.text)
            self.assertTrue(result.json()['pro'])
            self.assertEqual(result.json()['subscription_type'], 'annual')
            self.assertEqual(result.json()['subscription_price_currency'], 'USD')
            status = await self.http.get('/api/subscriptions/status/me', headers=self.headers)
            self.assertEqual(status.json()['pending_plan'], 'monthly')
            self.assertEqual(status.json()['subscription_price_display'], '$29.99')

    async def test_expired_subscription_status_is_explicit(self):
        self.mock_provider(expired=True)
        with patch.object(server, 'REVENUECAT_SECRET_API_KEY', 'server-secret'):
            response = await self.http.get('/api/subscriptions/status/me', headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()['pro'])
        self.assertEqual(response.json()['subscription_status'], 'expired')
        self.assertEqual(response.json()['free_searches_remaining'], 3)

    async def test_refresh_and_access_reject_database_expired_session(self):
        self.database.sessions.update_many({}, {'$set': {'expires_at': server.utcnow() - timedelta(seconds=1)}})
        self.assertEqual((await self.http.get('/api/users/me', headers=self.headers)).status_code, 401)
        self.assertEqual((await self.http.post('/api/auth/refresh', json={'refresh_token': self.tokens['refresh_token']})).status_code, 401)

    async def test_separate_device_sessions_share_one_account_budget(self):
        self.mock_provider()
        second = await server.issue_session(self.user, {'_id': 'different-device'})
        other_headers = {'Authorization': 'Bearer ' + second['access_token']}
        replies = await asyncio.gather(*(self.search_request(other_headers if i % 2 else self.headers) for i in range(8)))
        self.assertEqual(sum(r.status_code == 200 for r in replies), 3)
        self.assertEqual(self.database.users.find_one({'id': 'account-1'})['search_count'], 3)
