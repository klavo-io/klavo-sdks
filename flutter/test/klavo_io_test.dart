import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:klavo_io/klavo_io.dart';

String _fakeJwt(Map<String, dynamic> payload) {
  final h = KlavoPkce.base64UrlNoPad(
    utf8.encode(jsonEncode({'alg': 'RS256', 'typ': 'at+jwt'})),
  );
  final p = KlavoPkce.base64UrlNoPad(utf8.encode(jsonEncode(payload)));
  return '$h.$p.sig';
}

void main() {
  test('RFC 7636 PKCE S256 vector matches exactly', () {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    expect(
      KlavoPkce.challengeFor(verifier),
      'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    );
  });

  test(
    'validates exact RFC 9207 iss & state, preserves session on transient error, and coalesces 10 refreshes',
    () async {
      var refreshCalls = 0;
      var failTransient = true;
      final freshJwt = _fakeJwt({
        'sub': 'u-flut',
        'org_roles': ['owner'],
        'org_permissions': ['orders:read', 'orders:write'],
      });
      final expiredJwt = _fakeJwt({'sub': 'u-flut'});

      final mockHttp = MockClient((req) async {
        if (req.body.contains('grant_type=refresh_token')) {
          refreshCalls += 1;
          if (failTransient) {
            return http.Response(jsonEncode({'error': 'server_error'}), 503);
          }
          await Future<void>.delayed(const Duration(milliseconds: 25));
          return http.Response(
            jsonEncode({
              'access_token': freshJwt,
              'refresh_token': 'ref-new',
              'expires_in': 3600,
            }),
            200,
          );
        }
        return http.Response(jsonEncode({'error': 'unexpected'}), 400);
      });

      final store = InMemoryKlavoTokenStorage(
        KlavoSession(
          accessToken: expiredJwt,
          refreshToken: 'ref-old',
          expiresAt: DateTime.now().toUtc().subtract(
            const Duration(minutes: 1),
          ),
        ),
      );
      final client = KlavoClient(
        issuer: 'https://auth.klavo.test',
        clientId: 'acme-mobile',
        redirectUri: 'https://auth.klavo.test/oidc/native-callback/acme-mobile',
        storage: store,
        httpClient: mockHttp,
      );

      // Reject missing or trailing-slash mismatched iss
      expect(
        () => client.handleCallback(
          callbackUri: Uri.parse(
            'https://auth.klavo.test/oidc/native-callback/acme-mobile?code=c&state=s',
          ),
          expectedState: 's',
          codeVerifier: 'v',
        ),
        throwsA(isA<KlavoException>()),
      );
      expect(
        () => client.handleCallback(
          callbackUri: Uri.parse(
            'https://auth.klavo.test/oidc/native-callback/acme-mobile?code=c&state=s&iss=https://auth.klavo.test/',
          ),
          expectedState: 's',
          codeVerifier: 'v',
        ),
        throwsA(isA<KlavoException>()),
      );

      // Transient 503 preserves stored refresh token
      await expectLater(
        client.getValidAccessToken(),
        throwsA(isA<KlavoException>()),
      );
      expect((await store.load())?.refreshToken, 'ref-old');

      // Coalesce 10 concurrent refreshes into 1 POST
      failTransient = false;
      refreshCalls = 0;
      final tokens = await Future.wait(
        List.generate(10, (_) => client.getValidAccessToken()),
      );
      expect(refreshCalls, 1);
      expect(tokens.every((t) => t == freshJwt), isTrue);
      expect(
        client.currentSession?.principal?.hasPermission('orders:write'),
        isTrue,
      );
    },
  );

  test(
    'orgRequest rejects SSRF/non-leading-slash paths and validates orgSlug',
    () async {
      final store = InMemoryKlavoTokenStorage(
        KlavoSession(
          accessToken: _fakeJwt({'sub': 'u-1'}),
          refreshToken: 'ref-1',
          expiresAt: DateTime.now().toUtc().add(const Duration(hours: 1)),
        ),
      );
      final client = KlavoClient(
        issuer: 'https://auth.klavo.test',
        clientId: 'acme-mobile',
        redirectUri: 'https://auth.klavo.test/oidc/native-callback/acme-mobile',
        storage: store,
        httpClient: MockClient((_) async => http.Response('{}', 200)),
      );
      await expectLater(
        client.orgRequest('.evil.com/steal'),
        throwsA(isA<KlavoException>()),
      );
      await expectLater(
        client.orgRequest('//evil.com/steal'),
        throwsA(isA<KlavoException>()),
      );
      expect(
        () => client.orgPortalUri(orgSlug: '../admin'),
        throwsA(isA<KlavoException>()),
      );
      expect(
        () => KlavoClient(
          issuer: 'http://insecure.example',
          clientId: 'acme-mobile',
          redirectUri: 'http://insecure.example/cb',
        ),
        throwsArgumentError,
      );
    },
  );

  test(
    'KlavoLoopbackListener captures RFC 8252 callback on ephemeral localhost port',
    () async {
      final listener = KlavoLoopbackListener(appName: 'Acme Mobile');
      final future = listener.waitForCallback(
        onReady: (uri) async {
          final raw = http.Client();
          await raw.get(
            uri.replace(
              queryParameters: {
                'code': 'c1',
                'state': 's1',
                'iss': 'https://auth.klavo.test',
              },
            ),
          );
          raw.close();
        },
      );
      final received = await future;
      expect(received.queryParameters['code'], 'c1');
      expect(received.queryParameters['iss'], 'https://auth.klavo.test');
    },
  );

  test('KlavoClient builds branded account and org portal URIs', () {
    final client = KlavoClient(
      issuer: 'https://auth.klavo.test',
      clientId: 'acme-mobile',
      redirectUri: 'https://auth.klavo.test/oidc/native-callback/acme-mobile',
    );
    final acct = client.accountPortalUri(returnTo: 'https://app.test/security');
    expect(acct.path, '/flows/account/');
    expect(acct.queryParameters['client_id'], 'acme-mobile');
    expect(acct.queryParameters['return_to'], 'https://app.test/security');

    final org = client.orgPortalUri(
      orgSlug: 'acme',
      returnTo: 'https://app.test/',
    );
    expect(org.path, '/flows/org/acme/');
    expect(org.queryParameters['client_id'], 'acme-mobile');
    expect(org.queryParameters['return_to'], 'https://app.test/');
    expect(klavoIoVersion, '1.0.0');
  });

  test(
    'handleCallback fails closed on missing id_token or nonce mismatch when expectedNonce set',
    () async {
      var returnIdToken = false;
      var idTokenNonce = 'wrong-nonce';
      final mockHttp = MockClient((req) async {
        final payload = <String, dynamic>{
          'access_token': _fakeJwt({'sub': 'u-flut'}),
          'expires_in': 3600,
          if (returnIdToken)
            'id_token': _fakeJwt({'sub': 'u-flut', 'nonce': idTokenNonce}),
        };
        return http.Response(jsonEncode(payload), 200);
      });
      final client = KlavoClient(
        issuer: 'https://auth.klavo.test',
        clientId: 'acme-mobile',
        redirectUri: 'https://auth.klavo.test/oidc/native-callback/acme-mobile',
        storage: InMemoryKlavoTokenStorage(),
        httpClient: mockHttp,
      );
      final cb = Uri.parse(
        'https://auth.klavo.test/oidc/native-callback/acme-mobile?code=c&state=s&iss=https://auth.klavo.test',
      );
      await expectLater(
        client.handleCallback(
          callbackUri: cb,
          expectedState: 's',
          codeVerifier: 'v',
          expectedNonce: 'good-nonce',
        ),
        throwsA(isA<KlavoException>()),
      );
      returnIdToken = true;
      await expectLater(
        client.handleCallback(
          callbackUri: cb,
          expectedState: 's',
          codeVerifier: 'v',
          expectedNonce: 'good-nonce',
        ),
        throwsA(isA<KlavoException>()),
      );
      idTokenNonce = 'good-nonce';
      final session = await client.handleCallback(
        callbackUri: cb,
        expectedState: 's',
        codeVerifier: 'v',
        expectedNonce: 'good-nonce',
      );
      expect(session.principal?.sub, 'u-flut');
    },
  );
}
