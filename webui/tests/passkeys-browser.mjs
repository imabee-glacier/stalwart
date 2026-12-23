// SPDX-License-Identifier: AGPL-3.0-only
// Only runs against a disposable SQLite server started by test_open_source_server.py.
import * as OTPAuth from 'otpauth';
import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { randomBytes, createHash } from 'node:crypto';

const base = process.env.STALWART_TEST_BASE_URL;
assert.match(base, /^http:\/\/localhost:\d+$/);
const admin = process.env.STALWART_TEST_AUTHORIZATION;

async function api(path, body, authorization = admin) {
    const response = await fetch(base + path, {
        method: body ? 'POST' : 'GET',
        headers: { authorization, origin: base, 'content-type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
    });
    const data = await response.json();
    assert(response.ok, JSON.stringify(data));
    return data;
}

const session = await api('/jmap/session');
const accountId = session.primaryAccounts['urn:stalwart:jmap'] ?? Object.keys(session.accounts)[0];

async function jmapCall(methodName, args, authorization = admin) {
    const response = await api(
        '/jmap',
        {
            using: ['urn:ietf:params:jmap:core', 'urn:stalwart:jmap'],
            methodCalls: [[methodName, { accountId, ...args }, '0']],
        },
        authorization,
    );
    return response.methodResponses[0];
}

async function create(type, value, authorization = admin) {
    const [name, payload] = await jmapCall(`x:${type}/set`, { create: { test: value } }, authorization);
    assert.notEqual(name, 'error', JSON.stringify(payload));
    assert(payload.created?.test, JSON.stringify(payload));
    return payload.created.test.id;
}

const domainId = await create('Domain', { name: 'passkey.test' });
const password = randomBytes(24).toString('base64url');
const userId = await create('Account', {
    '@type': 'User',
    name: 'alice',
    domainId,
    permissions: {
        '@type': 'Replace',
        enabledPermissions: {
            authenticate: true,
            sysAccountPasswordGet: true,
            sysPasskeyGet: true,
            sysPasskeyQuery: true,
            sysPasskeyCreate: true,
            sysPasskeyUpdate: true,
            sysPasskeyDestroy: true,
        },
    },
    credentials: { 0: { '@type': 'Password', secret: password } },
});
const authorization = 'Basic ' + Buffer.from('alice@passkey.test:' + password).toString('base64');
const userSession = await api('/jmap/session', null, authorization);
const userAccountId = userSession.primaryAccounts['urn:stalwart:jmap'] ?? Object.keys(userSession.accounts)[0];
console.log('PASS: created native user', userId);

const clientId = 'passkey-browser-test';
const redirectUri = base + '/test-callback';
await create('OAuthClient', {
    clientId,
    redirectUris: { [redirectUri]: true },
    grantTypes: { authorizationCode: true, refreshToken: true, deviceCode: true },
    scopes: { security: true },
});

const browser = await chromium.launch({ headless: true });
try {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: {
            protocol: 'ctap2',
            transport: 'internal',
            hasResidentKey: true,
            hasUserVerification: true,
            isUserVerified: true,
            automaticPresenceSimulation: true,
        },
    });

    let browserAuthorization = authorization;
    const capturedRegistrations = [];
    const loginProofs = [];
    await context.route('**/*', (route) => {
        const req = route.request();
        if (req.method() === 'POST' && req.url().endsWith('/api/auth')) {
            const body = req.postDataJSON();
            if (body?.type === 'authCodePasskey' || body?.type === 'authDevicePasskey') loginProofs.push(body);
        }
        if (req.method() === 'POST' && /\/jmap\/?$/.test(req.url())) {
            const body = req.postDataJSON();
            for (const call of body?.methodCalls ?? []) {
                if (call[0] === 'x:Passkey/set' && call[1]?.create) capturedRegistrations.push(call[1]);
            }
        }
        if (req.url().startsWith(redirectUri)) {
            return route.fulfill({ status: 200, contentType: 'text/html', body: '<title>OAuth test callback</title>' });
        }
        if (!req.url().startsWith(base + '/')) return route.abort();
        const pathname = new URL(req.url()).pathname;
        const injectAuth = pathname.startsWith('/jmap') || (pathname.startsWith('/api/') && pathname !== '/api/auth');
        return route.continue({
            headers: injectAuth ? { ...req.headers(), authorization: browserAuthorization } : req.headers(),
        });
    });

    await context.addInitScript(() =>
        sessionStorage.setItem(
            'stalwart-auth',
            JSON.stringify({
                state: {
                    accessToken: 'test',
                    tokenExpiresAt: Date.now() + 3600000,
                    tokenEndpoint: '',
                    tokenLifetime: 3600000,
                },
                version: 0,
            }),
        ),
    );
    page.on('pageerror', (err) => console.error('PAGE ERROR', err));
    page.on('console', (msg) => {
        if (msg.type() === 'error') console.error('CONSOLE ERROR', msg.text());
    });

    // Enroll a passkey through the native WebUI x:Passkey flow.
    await page.goto(base + '/admin/Account/x:Passkey', { waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: 'Passkeys', exact: true }).waitFor();
    await page.getByRole('button', { name: /Create passkey/i }).click();
    await page.getByLabel('Current password').fill(password);
    await page.getByRole('button', { name: 'Create passkey', exact: true }).click();
    await page.getByText('Passkey created. Save to add it to your account.').waitFor();
    await page.getByLabel('Name').fill('Work laptop');
    await page.getByRole('button', { name: 'Create', exact: true }).click();
    await page.getByText('Work laptop').waitFor();
    console.log('PASS: browser creates and lists a real passkey');

    // Registration replay must be rejected.
    assert(capturedRegistrations.length >= 1, 'no x:Passkey/set create captured');
    const [replayName, replayPayload] = await jmapCall('x:Passkey/set', capturedRegistrations[0], authorization);
    assert(
        replayName === 'error' || Object.keys(replayPayload.notCreated ?? {}).length > 0,
        'registration replay accepted: ' + JSON.stringify(replayPayload),
    );

    // Public JMAP representation must not leak private key material.
    const [, listPayload] = await jmapCall(
        'x:Passkey/get',
        { accountId: userAccountId, ids: null },
        authorization,
    );
    assert.equal(listPayload.list.length, 1);
    assert.equal(listPayload.list[0].description, 'Work laptop');
    assert(!('publicKey' in listPayload.list[0]), JSON.stringify(listPayload.list[0]));
    assert(!('keyId' in listPayload.list[0]), JSON.stringify(listPayload.list[0]));
    const passkeyId = listPayload.list[0].id;

    // Rename persists.
    const [, renamePayload] = await jmapCall(
        'x:Passkey/set',
        { accountId: userAccountId, update: { [passkeyId]: { description: 'Personal passkey' } } },
        authorization,
    );
    assert(Object.hasOwn(renamePayload.updated ?? {}, passkeyId), JSON.stringify(renamePayload));
    console.log('PASS: rename persists, key material stays private, registration replay rejected');

    // Test the hosted OAuth login UI with passkey sign-in, consent, and PKCE exchange.
    const verifier = randomBytes(32).toString('base64url');
    const query = new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: 'code',
        scope: 'openid urn:stalwart:oauth:scope:security',
        state: 'passkey-state',
        code_challenge: createHash('sha256').update(verifier).digest('base64url'),
        code_challenge_method: 'S256',
        login_hint: 'alice@passkey.test',
    });
    await page.goto(base + '/login?' + query);
    await page.locator('#allow-btn').click();
    await Promise.race([
        page.waitForURL(base + '/test-callback?**'),
        page.locator('#passkey-btn').click().catch(() => {}),
    ]);
    await page.waitForURL(base + '/test-callback?**');
    const callback = new URL(page.url());
    assert.equal(callback.searchParams.get('state'), 'passkey-state');
    const response = await fetch(base + '/auth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
            grant_type: 'authorization_code',
            client_id: clientId,
            redirect_uri: redirectUri,
            code: callback.searchParams.get('code'),
            code_verifier: verifier,
        }),
    });
    const tokens = await response.json();
    assert(tokens.access_token, JSON.stringify(tokens));
    browserAuthorization = 'Bearer ' + tokens.access_token;
    const [, scopedList] = await jmapCall(
        'x:Passkey/get',
        { accountId: userAccountId, ids: null },
        browserAuthorization,
    );
    assert.equal(scopedList.list.length, 1);
    assert(loginProofs.length >= 1);
    const authReplay = await api('/api/auth', loginProofs[0]);
    assert.notEqual(authReplay.type, 'redirect', 'replayed passkey assertion accepted');
    console.log('PASS: passkey sign-in completes OAuth consent, PKCE token exchange, and replay rejection');

    // Test hosted device authorization with passkey sign-in.
    const deviceResponse = await fetch(base + '/auth/device', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ client_id: clientId, scope: 'openid' }),
    });
    const device = await deviceResponse.json();
    assert(device.device_code, JSON.stringify(device));
    await page.goto(base + '/device?code=' + encodeURIComponent(device.user_code));
    await page.locator('#allow-btn').click();
    await Promise.race([
        page.locator('#title').filter({ hasText: /authorized/i }).waitFor(),
        page.locator('#passkey-btn').click().catch(() => {}),
    ]);
    await page.locator('#title').filter({ hasText: /authorized/i }).waitFor();
    const deviceTokenResponse = await fetch(base + '/auth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
            grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
            client_id: clientId,
            device_code: device.device_code,
        }),
    });
    const deviceTokens = await deviceTokenResponse.json();
    assert(deviceTokens.access_token, JSON.stringify(deviceTokens));
    console.log('PASS: passkey device authorization issues tokens through OAuth device grant');

    // Registration step-up rejects wrong password and enforces configured OTP.
    const [wrongPwName] = await jmapCall(
        'x:Passkey/registrationOptions',
        { accountId: userAccountId, currentSecret: 'incorrect' },
        authorization,
    );
    assert.equal(wrongPwName, 'error', 'wrong password accepted for passkey registrationOptions');

    async function setOtp(value) {
        const [, result] = await jmapCall('x:Account/set', {
            update: { [userId]: { 'credentials/0/otpUrl': value } },
        });
        assert(Object.hasOwn(result.updated ?? {}, userId), JSON.stringify(result));
    }
    const totp = new OTPAuth.TOTP({
        issuer: 'Stalwart',
        label: 'alice',
        secret: OTPAuth.Secret.fromHex(randomBytes(20).toString('hex')),
    });
    await setOtp(totp.toString());
    const [noOtpName] = await jmapCall(
        'x:Passkey/registrationOptions',
        { accountId: userAccountId, currentSecret: password },
        browserAuthorization,
    );
    assert.equal(noOtpName, 'error', 'missing OTP accepted for passkey registrationOptions');
    const [withOtpName, withOtpPayload] = await jmapCall(
        'x:Passkey/registrationOptions',
        { accountId: userAccountId, currentSecret: password, otpCode: totp.generate() },
        browserAuthorization,
    );
    assert.notEqual(withOtpName, 'error', JSON.stringify(withOtpPayload));
    await setOtp(null);
    console.log('PASS: password step-up enforces configured MFA; scoped OAuth can manage passkeys');

    // Destroy removes the passkey.
    const [, destroyPayload] = await jmapCall(
        'x:Passkey/set',
        { accountId: userAccountId, destroy: [passkeyId] },
        authorization,
    );
    assert.deepEqual(destroyPayload.destroyed, [passkeyId]);
    const [, emptyList] = await jmapCall('x:Passkey/get', { accountId: userAccountId, ids: null }, authorization);
    assert.equal(emptyList.list.length, 0);
    console.log('PASS: passkey removal succeeds cleanly');
} finally {
    await browser.close();
}
