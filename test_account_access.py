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
                      sandbox=False, failure=False, malformed=False, grace=False, anonymous_only=False):
        expiry = server.utcnow() + timedelta(days=-1 if expired else 5)
        self.provider_calls = []
        async def handler(request):
            self.provider_calls.append(request)
            await asyncio.sleep(0)
            if 'revenuecat' in request.url.host:
                if failure:
                    return httpx.Response(503, json={})
                if anonymous_only and 'RCAnonymousID' not in request.url.path:
                    return httpx.Response(200, json={'subscriber': {'entitlements': {}, 'subscriptions': {}}})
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

    @patch("email_service.httpx.post")
    @patch.dict("os.environ", {"RESEND_API_KEY": "test", "EMAIL_FROM": "test@example.net"})
    async def test_password_reset_email_expiry_and_login(self, send):
        email = self.user["email"]
        address = {"email": email.upper()}
        forgot = "/api/auth/forgot-password"
        reset = "/api/auth/reset-password"
        now = server.utcnow().replace(microsecond=0)
        with patch.object(server, "utcnow", return_value=now), patch.object(server.secrets, "randbelow", return_value=123):
            requested = await self.http.post(forgot, json=address)
            unknown = await self.http.post(forgot, json={"email": "unknown@example.com"})
            self.assertEqual(requested.status_code, 200)
            self.assertEqual(unknown.status_code, 404)
            self.assertIn("try another address", unknown.json()["detail"])
            await self.http.post(forgot, json=address)
            send.assert_called_once()
            message = send.call_args.kwargs["json"]
            self.assertEqual(message["to"], [email])
            self.assertIn("000123", message["text"])
            self.assertIn("000123", message["html"])
            self.assertIn("10 minutes", message["html"])
            user = self.database.users.find_one({"email": email})
            self.assertEqual(user["password_reset"]["expires"], now + timedelta(minutes=10))
            self.assertNotIn("password_reset", server.safe_user(user))

        data = {**address, "otp": "000123", "password": "a-new-password"}
        with patch.object(server, "utcnow", return_value=now + timedelta(minutes=10)):
            expired = await self.http.post(reset, json=data)
            self.assertEqual(expired.status_code, 400)
            self.assertEqual(expired.json()["detail"], "Your verification code has expired. Please request a new code to continue.")
            with patch.object(server.secrets, "randbelow", return_value=456):
                await self.http.post(forgot, json=address)
            incorrect = await self.http.post(reset, json=data)
            self.assertEqual(incorrect.status_code, 400)
            self.assertEqual(incorrect.json()["detail"], "The verification code you entered is incorrect. Please check and try again.")
            data["otp"] = "000456"
            self.assertEqual((await self.http.post(reset, json=data)).status_code, 200)
            self.assertEqual((await self.http.post(reset, json=data)).status_code, 400)
        self.assertFalse(self.database.sessions.count_documents({"user_id": self.user["id"]}))
        for password, expected in [(self.password, 401), (data["password"], 200)]:
            response = await self.http.post("/api/auth/login", json={**address, "password": password})
            self.assertEqual(response.status_code, expected)

    @patch("server.send_password_reset_email")
    async def test_password_reset_attempt_limit_and_email_retry(self, send):
        address = {"email": self.user["email"]}
        send.side_effect = server.EmailDeliveryError("test")
        self.assertEqual((await self.http.post("/api/auth/forgot-password", json=address)).status_code, 503)
        send.side_effect = None
        self.assertEqual((await self.http.post("/api/auth/forgot-password", json=address)).status_code, 200)
        code = send.call_args.args[1]
        wrong = "000000" if code != "000000" else "999999"
        for guess in [wrong] * 5 + [code]:
            payload = {**address, "otp": guess, "password": "replacement"}
            self.assertEqual((await self.http.post("/api/auth/reset-password", json=payload)).status_code, 400)

    async def search_request(self, headers=None):
        return await self.http.post('/api/search', headers=headers or self.headers, json=self.search)

    async def guest_headers(self):
        result = await self.http.post('/api/auth/device', json={'platform': 'android', 'guest': True})
        self.assertEqual(result.status_code, 200, result.text)
        return {'X-Device-Token': result.json()['device_token'], 'X-Guest-ID': result.json()['guest_id']}

    async def test_lifetime_grants_survive_login_device_change_and_store_sync(self):
        self.mock_provider(failure=True)
        for n, email in enumerate((
            "vickara42@outlook.com", "vickara23@outlook.com",
            "bordasflorin@icloud.com", "abdulghafoor1525@gmail.com",
        )):
            user = {**self.user, "id": f"grant-{n}", "email": email, "search_count": 3,
                    "pro": False, "pro_expires_at": server.utcnow() - timedelta(days=1)}
            user.pop("_id", None)
            self.database.users.insert_one(user)
            for platform in ("ios", "android"):
                device = await self.http.post("/api/auth/device", json={"platform": platform, "guest": True})
                headers = {"X-Device-Token": device.json()["device_token"]}
                login = await self.http.post("/api/auth/login", json={"email": email, "password": self.password}, headers=headers)
                self.assertEqual(login.json()["user"]["subscription_type"], "lifetime")
                headers["Authorization"] = "Bearer " + login.json()["access_token"]
                sync = await self.http.post("/api/subscriptions/sync", headers=headers, json={
                    "active": False, "plan": "free", "entitlement_identifier": "dishfinder_pro"})
                status = await self.http.get("/api/subscriptions/status/me", headers=headers)
                search = await self.search_request(headers)
                for response in (sync, status, search):
                    self.assertEqual(response.status_code, 200, response.text)
                    info = response.json()
                    self.assertTrue(info["pro"])
                    self.assertEqual(info["searches_remaining"], "unlimited")
                    self.assertEqual(info["subscription_type"], "lifetime")
                    self.assertIsNone(info["pro_expires_at"])
                self.assertEqual(self.database.users.find_one({"id": user["id"]})["search_count"], 3)
        self.assertFalse(any("revenuecat" in req.url.host for req in self.provider_calls))

    async def test_lifetime_requires_verified_registered_identity(self):
        named = {**self.user, "email": "vickara42@outlook.com"}
        for record in (self.user, {**named, "is_anonymous": True}, {**named, "is_email_verified": False},
                       {k: v for k, v in named.items() if k != "is_email_verified"}):
            self.assertFalse(server.is_pro(record))
        response = await self.http.post("/api/subscriptions/sync", headers=self.headers, json={
            "active": True, "plan": "lifetime", "entitlement_identifier": "dishfinder_pro"})
        self.assertEqual(response.status_code, 422)

    async def test_guest_concurrency_and_registration(self):
        self.mock_provider()
        for count in (1, 3):
            headers = await self.guest_headers()
            self.assertEqual((await self.http.get('/api/favourites/me', headers=headers)).status_code, 401)
            self.assertEqual((await self.search_request({**headers, 'X-Guest-ID': 'bad'})).status_code, 401)
            results = await asyncio.gather(*(self.search_request(headers) for _ in range(6 if count == 3 else 1)))
            self.assertEqual(sum(r.status_code == 200 for r in results), count)
            if count == 3:
                self.assertEqual((await self.search_request(headers)).json()['detail']['code'], 'SEARCH_LIMIT_REACHED')
            with patch.object(server, 'deliver_verification_email', new=AsyncMock()):
                signup = await self.http.post('/api/auth/register', headers=headers,
                    json={'email': f'guest{count}@example.com', 'password': self.password})
            self.assertEqual(signup.json()['user']['search_count'], count)
            self.assertEqual(self.database.search_history.count_documents({}), 0)

    async def test_guest_import_retry_and_logout(self):
        self.search["country_code"] = "RO"
        self.mock_provider()
        headers = await self.guest_headers()
        self.database.users.update_one({'id': self.user['id']}, {'$set': {'search_count': 1}})
        item = (await self.search_request(headers)).json()['history_item']
        for _ in range(2):
            login = await self.http.post('/api/auth/login', headers=headers,
                json={'email': self.user['email'], 'password': self.password})
            self.assertEqual(login.json()['user']['search_count'], 2)
            account = {**headers, 'Authorization': 'Bearer ' + login.json()['access_token']}
            imported = await self.http.post('/api/search-history/me', headers=account, json=[item])
            self.assertEqual(len(imported.json()['history']), 1)
            self.assertEqual(imported.json()['history'][0]['country_code'], 'RO')
        self.assertEqual((await self.search_request(account)).status_code, 200)
        await self.http.post('/api/auth/logout', headers=account)
        self.assertEqual((await self.search_request(headers)).status_code, 403)

    async def test_guest_subscription_is_verified(self):
        headers = await self.guest_headers()
        headers['X-Store-User'] = '$RCAnonymousID:' + 'a' * 32
        self.mock_provider(entitlement=True)
        with patch.object(server, 'REVENUECAT_SECRET_API_KEY', 'test'):
            for _ in range(4):
                result = await self.search_request(headers)
                self.assertEqual(result.json()['searches_remaining'], 'unlimited')
                self.assertEqual(result.json()['search_count'], 0)
            self.assertIn('RCAnonymousID', self.provider_calls[0].url.path)

    async def test_purchase_before_registration_stays_with_first_account(self):
        headers = await self.guest_headers()
        headers['X-Store-User'] = '$RCAnonymousID:' + 'b' * 32
        self.mock_provider(anonymous_only=True)
        with patch.object(server, 'REVENUECAT_SECRET_API_KEY', 'test'):
            sync = await self.http.post('/api/subscriptions/sync', headers=headers, json={
                'active': False, 'plan': 'free', 'entitlement_identifier': 'dishfinder_pro'})
            self.assertTrue(sync.json()['pro'])
            with patch.object(server, 'deliver_verification_email', new=AsyncMock()):
                signup = await self.http.post('/api/auth/register', headers=headers,
                    json={'email': 'buyer@example.com', 'password': self.password})
            user = signup.json()['user']
            self.assertNotIn('guest_store', user)
            self.database.users.update_one({'id': user['id']}, {'$set': {'is_email_verified': True}})
            account = {**headers, 'Authorization': 'Bearer ' + signup.json()['access_token']}
            self.assertTrue((await self.search_request(account)).json()['pro'])
            self.assertEqual((await self.search_request(headers)).status_code, 409)
            self.assertEqual(self.database.users.find_one({'id': user['id']})['guest_store'], headers['X-Store-User'])
            second = await self.http.post('/api/auth/login', headers=headers,
                json={'email': self.other['email'], 'password': self.password})
            other_headers = {**headers, 'Authorization': 'Bearer ' + second.json()['access_token']}
            self.assertFalse((await self.search_request(other_headers)).json()['pro'])
            self.assertNotIn('guest_store', self.database.users.find_one({'id': self.other['id']}))

    async def test_guest_and_account_cannot_spend_the_same_last_search(self):
        self.mock_provider()
        headers = await self.guest_headers()
        await self.search_request(headers)
        await self.search_request(headers)
        login = await self.http.post('/api/auth/login', headers=headers,
            json={'email': self.user['email'], 'password': self.password})
        account = {**headers, 'Authorization': 'Bearer ' + login.json()['access_token']}
        responses = await asyncio.gather(self.search_request(headers), self.search_request(account))
        self.assertEqual(sum(response.status_code == 200 for response in responses), 1)
        for identity in (headers, account):
            self.assertEqual((await self.search_request(identity)).status_code, 403)

    async def test_guest_device_reuse_and_rate_limit(self):
        headers = await self.guest_headers()
        restored = await self.http.post('/api/auth/device', headers=headers, json={'platform': 'android', 'guest': True})
        self.assertEqual(restored.json()['guest_id'], headers['X-Guest-ID'])
        self.assertEqual((await self.search_request({**headers, 'Authorization': 'Bearer expired'})).status_code, 401)
        for _ in range(29):
            await self.guest_headers()
        limited = await self.http.post('/api/auth/device', json={'platform': 'ios', 'guest': True})
        self.assertEqual(limited.status_code, 429)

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
        result = await self.search_request({'Authorization': 'Bearer ' + login.json()['access_token'], 'X-Device-Token': device.json()['device_token']})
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
        second, other_headers = await self.enroll_and_login()
        replies = await asyncio.gather(*(self.search_request(other_headers if i % 2 else self.headers) for i in range(8)))
        self.assertEqual(sum(r.status_code == 200 for r in replies), 3)
        self.assertEqual(self.database.users.find_one({'id': 'account-1'})['search_count'], 3)

    async def enroll_and_login(self, platform='ios', **payload):
        enrollment = await self.http.post('/api/auth/device', json={'platform': platform, **payload})
        self.assertEqual(enrollment.status_code, 200, enrollment.text)
        device_token = enrollment.json()['device_token']
        login = await self.http.post('/api/auth/login', headers={'X-Device-Token': device_token},
                                     json={'email': self.user['email'], 'password': self.password})
        self.assertEqual(login.status_code, 200, login.text)
        return login.json(), {'Authorization': 'Bearer ' + login.json()['access_token'], 'X-Device-Token': device_token}

    async def test_real_device_logins_and_logout_are_independent(self):
        first, a = await self.enroll_and_login()
        second, b = await self.enroll_and_login('android', android_id='0123456789abcdef')
        self.assertNotEqual(jwt.get_unverified_claims(first['access_token'])['sid'], jwt.get_unverified_claims(second['access_token'])['sid'])
        for headers in (a, b):
            self.assertEqual((await self.http.get('/api/auth/me', headers=headers)).status_code, 200)
        self.assertEqual((await self.http.post('/api/auth/logout', headers=a)).status_code, 200)
        self.assertEqual((await self.http.get('/api/auth/me', headers=a)).status_code, 401)
        self.assertEqual((await self.http.get('/api/auth/me', headers=b)).status_code, 200)
        rotated = await self.http.post('/api/auth/refresh', headers={'X-Device-Token': b['X-Device-Token']}, json={'refresh_token': second['refresh_token']})
        self.assertEqual(rotated.status_code, 200)
        replay = await self.http.post('/api/auth/refresh', headers={'X-Device-Token': a['X-Device-Token']}, json={'refresh_token': first['refresh_token']})
        self.assertEqual(replay.status_code, 401)
        self.assertEqual((await self.http.get('/api/auth/me', headers=b)).status_code, 200)

    async def test_actual_devices_share_last_credit_concurrently(self):
        _, a = await self.enroll_and_login()
        _, b = await self.enroll_and_login()
        self.mock_provider()
        self.database.users.update_one({'id': self.user['id']}, {'$set': {'search_count': 2}})
        replies = await asyncio.gather(*(self.search_request(a if i % 2 else b) for i in range(8)))
        self.assertEqual(sum(r.status_code == 200 for r in replies), 1)
        self.assertEqual(sum(r.status_code == 403 for r in replies), 7)
        for headers in (a, b):
            for path in ('/api/auth/me', '/api/users/me', '/api/subscriptions/status/me'):
                status = await self.http.get(path, headers=headers)
                self.assertEqual(status.status_code, 200, status.text)
                self.assertEqual(status.json()['search_count'], 3)
                self.assertEqual(status.json()['free_searches_remaining'], 0)

    async def test_stale_credential_reenrollment_and_login_preserve_quota(self):
        tokens, old = await self.enroll_and_login()
        self.database.users.update_one({'id': self.user['id']}, {'$set': {'search_count': 2}})
        self.database.devices.delete_one({'_id': server.token_hash(old['X-Device-Token'])})
        for path, body in (('/api/auth/device', {'platform': 'ios'}), ('/api/auth/login', {'email': self.user['email'], 'password': self.password})):
            result = await self.http.post(path, headers={'X-Device-Token': old['X-Device-Token']}, json=body)
            self.assertEqual(result.status_code, 401)
            self.assertEqual(result.json()['detail'], {'code': 'DEVICE_CREDENTIAL_INVALID', 'message': 'Invalid device credential'})
        fresh, headers = await self.enroll_and_login()
        self.assertEqual(fresh['user']['search_count'], 2)
        self.assertEqual(fresh['user']['free_searches_remaining'], 1)
        # A new enrollment cannot move the old session or its refresh token.
        moved = {**headers, 'Authorization': old['Authorization']}
        self.assertEqual((await self.http.get('/api/auth/me', headers=moved)).json()['detail']['code'], 'DEVICE_SESSION_MISMATCH')
        result = await self.http.post('/api/auth/refresh', headers={'X-Device-Token': headers['X-Device-Token']}, json={'refresh_token': tokens['refresh_token']})
        self.assertEqual(result.json()['detail']['code'], 'DEVICE_SESSION_MISMATCH')
        self.assertEqual((await self.http.get('/api/auth/me', headers=headers)).status_code, 200)

    async def test_device_bound_sessions_require_matching_header_on_all_paths(self):
        tokens, a = await self.enroll_and_login()
        _, b = await self.enroll_and_login()
        for path in ('/api/auth/me', '/api/users/me', '/api/favourites/me', '/api/search-history/me', '/api/subscriptions/status/me'):
            for header, code in (({'Authorization': a['Authorization']}, 'DEVICE_CREDENTIAL_REQUIRED'), ({**a, 'X-Device-Token': b['X-Device-Token']}, 'DEVICE_SESSION_MISMATCH')):
                response = await self.http.get(path, headers=header)
                self.assertEqual(response.status_code, 401, (path, response.text))
                self.assertEqual(response.json()['detail']['code'], code)
        mismatch = {**a, 'X-Device-Token': b['X-Device-Token']}
        self.assertEqual((await self.search_request(mismatch)).status_code, 401)
        self.assertEqual((await self.http.post('/api/auth/logout', headers=mismatch)).status_code, 401)
        self.assertEqual((await self.http.post('/api/auth/refresh', json={'refresh_token': tokens['refresh_token']})).json()['detail']['code'], 'DEVICE_CREDENTIAL_REQUIRED')
        self.assertEqual((await self.http.get('/api/auth/me', headers=a)).status_code, 200)

    async def test_invalid_device_shapes_are_not_silently_enrolled(self):
        before = self.database.devices.count_documents({})
        for token in ('', 'short', 'x' * 201, 'stale-' * 8):
            result = await self.http.post('/api/auth/device', headers={'X-Device-Token': token}, json={'platform': 'ios'})
            self.assertEqual(result.status_code, 401)
            self.assertEqual(result.json()['detail']['code'], 'DEVICE_CREDENTIAL_INVALID')
        self.assertEqual(self.database.devices.count_documents({}), before)
        with self.assertRaises(HTTPException) as error:
            await server.require_device(None)
        self.assertEqual(error.exception.detail['code'], 'DEVICE_CREDENTIAL_REQUIRED')

    async def test_valid_device_wrong_password_unverified_and_account_isolation(self):
        _, headers = await self.enroll_and_login()
        device = {'X-Device-Token': headers['X-Device-Token']}
        wrong = await self.http.post('/api/auth/login', headers=device, json={'email': self.user['email'], 'password': 'wrong-password'})
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual((await self.http.get('/api/users/account-2', headers=headers)).status_code, 403)
        self.database.users.update_one({'id': self.user['id']}, {'$set': {'is_email_verified': False}})
        login = await self.http.post('/api/auth/login', headers=device, json={'email': self.user['email'], 'password': self.password})
        self.assertEqual(login.status_code, 403)
        self.assertEqual(login.json()['code'], 'EMAIL_NOT_VERIFIED')
        response = await self.search_request({**device, 'Authorization': 'Bearer ' + login.json()['access_token']})
        self.assertEqual(response.json()['detail']['code'], 'EMAIL_NOT_VERIFIED')

    async def test_legacy_shared_device_usage_is_not_assigned_or_reset(self):
        self.database.users.update_one({'id': self.user['id']}, {'$unset': {'account_quota_version': '', 'search_count': ''}, '$set': {'legacy_quota_id': 'shared'}})
        self.database.users.update_one({'id': self.other['id']}, {'$set': {'legacy_quota_id': 'shared'}})
        self.database.device_quotas.insert_one({'_id': 'shared', 'search_count': 3})
        self.database.search_history.insert_many([{'user_id': self.user['id'], 'id': str(i)} for i in range(2)])
        tokens, headers = await self.enroll_and_login()
        self.assertEqual(tokens['user']['search_count'], 2)
        self.assertTrue(tokens['user']['quota_migration_review_required'])
        response = await self.search_request(headers)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()['detail']['code'], 'ACCOUNT_QUOTA_MIGRATION_REQUIRED')
        # More installations cannot clear the persisted review flag or usage.
        again, _ = await self.enroll_and_login()
        self.assertTrue(again['user']['quota_migration_review_required'])
        self.assertEqual(again['user']['search_count'], 2)
        other = await server.account_usage(self.database.users.find_one({'id': self.other['id']}))
        self.assertEqual(other['search_count'], 0)
        self.assertTrue(other['quota_migration_review_required'])

    async def test_legacy_account_and_history_usage_use_maximum_not_sum(self):
        self.database.users.update_one({'id': self.user['id']}, {'$unset': {'account_quota_version': ''}, '$set': {'search_count': 2, 'legacy_quota_migrated': True}})
        self.database.search_history.insert_many([{'user_id': self.user['id'], 'id': str(i)} for i in range(3)])
        migrated = await server.account_usage(self.database.users.find_one({'id': self.user['id']}))
        self.assertEqual(migrated['search_count'], 3)
        self.assertFalse(migrated['quota_migration_review_required'])
        self.assertEqual((await self.search_request()).status_code, 403)

    async def test_refresh_replay_only_revokes_affected_device_session(self):
        first, a = await self.enroll_and_login()
        _, b = await self.enroll_and_login()
        request = {'refresh_token': first['refresh_token']}
        device = {'X-Device-Token': a['X-Device-Token']}
        rotated = await self.http.post('/api/auth/refresh', headers=device, json=request)
        self.assertEqual(rotated.status_code, 200)
        self.assertNotEqual(rotated.json()['refresh_token'], first['refresh_token'])
        self.assertEqual((await self.http.post('/api/auth/refresh', headers=device, json=request)).status_code, 401)
        self.assertEqual((await self.http.get('/api/auth/me', headers=a)).status_code, 401)
        self.assertEqual((await self.http.get('/api/auth/me', headers=b)).status_code, 200)

    async def test_legacy_null_binding_is_claimed_once_and_cannot_move(self):
        sid = jwt.get_unverified_claims(self.tokens['access_token'])['sid']
        self.database.sessions.update_one({'id': sid}, {'$set': {'device_id': None}})
        first = await self.http.post('/api/auth/device', json={'platform': 'ios'})
        second = await self.http.post('/api/auth/device', json={'platform': 'ios'})
        a = {**self.headers, 'X-Device-Token': first.json()['device_token']}
        b = {**self.headers, 'X-Device-Token': second.json()['device_token']}
        replies = await asyncio.gather(self.http.get('/api/auth/me', headers=a), self.http.get('/api/auth/me', headers=b))
        self.assertEqual(sorted(r.status_code for r in replies), [200, 401])
        self.assertEqual((await self.http.get('/api/auth/me', headers=self.headers)).json()['detail']['code'], 'DEVICE_CREDENTIAL_REQUIRED')
        self.assertEqual(self.database.sessions.find_one({'id': sid})['device_id'], server.token_hash(first.json()['device_token']))
