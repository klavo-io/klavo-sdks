import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_web_auth_2/flutter_web_auth_2.dart';
import 'package:http/http.dart' as http;
import 'package:url_launcher/url_launcher.dart';

import 'loopback_listener.dart';
import 'pkce.dart';
import 'principal.dart';
import 'storage.dart';

final RegExp _orgSlugRegex = RegExp(r'^[a-z0-9][a-z0-9_-]{0,63}$');
const Set<String> _terminalRefreshErrors = <String>{
  'invalid_grant',
  'invalid_client',
  'unauthorized_client',
};

bool _constantTimeEquals(String a, String b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return diff == 0;
}

class KlavoException implements Exception {
  KlavoException(this.message, {this.code});
  final String message;
  final String? code;

  @override
  String toString() => 'KlavoException(${code ?? "error"}): $message';
}

class KlavoDeviceAuthorization {
  const KlavoDeviceAuthorization({
    required this.deviceCode,
    required this.userCode,
    required this.verificationUri,
    this.verificationUriComplete,
    required this.expiresIn,
    required this.interval,
  });

  final String deviceCode;
  final String userCode;
  final String verificationUri;
  final String? verificationUriComplete;
  final int expiresIn;
  final int interval;

  factory KlavoDeviceAuthorization.fromJson(Map<String, dynamic> json) =>
      KlavoDeviceAuthorization(
        deviceCode: json['device_code'] as String,
        userCode: json['user_code'] as String,
        verificationUri: json['verification_uri'] as String,
        verificationUriComplete: json['verification_uri_complete'] as String?,
        expiresIn: (json['expires_in'] as num?)?.toInt() ?? 600,
        interval: (json['interval'] as num?)?.toInt() ?? 5,
      );
}

/// Official Klavo OIDC / OAuth 2.1 client for Flutter (mobile, macOS, Windows, Linux & POS kiosks).
class KlavoClient {
  KlavoClient({
    required String issuer,
    required this.clientId,
    required this.redirectUri,
    this.scope = 'openid profile email organizations offline_access',
    this.resource,
    this.appName = 'Klavo App',
    this.preferLoopbackOnDesktop = true,
    this.allowInsecureHttp = false,
    this.requestTimeout = const Duration(seconds: 15),
    KlavoTokenStorage? storage,
    http.Client? httpClient,
  }) : issuer = issuer.replaceAll(RegExp(r'/+$'), ''),
       storage = storage ?? KlavoSecureTokenStorage(),
       _http = httpClient ?? http.Client() {
    final parsed = Uri.tryParse(this.issuer);
    if (parsed == null || !parsed.hasScheme || parsed.host.isEmpty) {
      throw ArgumentError.value(
        issuer,
        'issuer',
        'Issuer must be a valid URL.',
      );
    }
    if (parsed.scheme.toLowerCase() != 'https' &&
        !(allowInsecureHttp && parsed.scheme.toLowerCase() == 'http')) {
      throw ArgumentError.value(
        issuer,
        'issuer',
        'Issuer must use HTTPS (set allowInsecureHttp: true for local dev).',
      );
    }
  }

  final String issuer;
  final String clientId;
  final String redirectUri;
  final String scope;
  final String? resource;
  final String appName;
  final bool preferLoopbackOnDesktop;
  final bool allowInsecureHttp;
  final Duration requestTimeout;
  final KlavoTokenStorage storage;
  final http.Client _http;

  KlavoSession? _cachedSession;
  Future<KlavoSession>? _inFlightRefresh;

  Uri get _issuerUri => Uri.parse(issuer);

  Future<KlavoSession?> hydrate() async {
    _cachedSession = await storage.load();
    return _cachedSession;
  }

  KlavoSession? get currentSession => _cachedSession;

  void _validateOrgSlug(String orgSlug) {
    if (!_orgSlugRegex.hasMatch(orgSlug)) {
      throw KlavoException(
        'Invalid organization slug "$orgSlug".',
        code: 'invalid_org_slug',
      );
    }
  }

  Uri buildAuthorizeUri({
    required KlavoPkce pkce,
    String? redirectUriOverride,
    String? prompt,
    String? organization,
    String? connection,
    String? loginHint,
  }) {
    if (organization != null) _validateOrgSlug(organization);
    final params = <String, String>{
      'response_type': 'code',
      'client_id': clientId,
      'redirect_uri': redirectUriOverride ?? redirectUri,
      'scope': scope,
      'state': pkce.state,
      'nonce': pkce.nonce,
      'code_challenge': pkce.challenge,
      'code_challenge_method': 'S256',
      if (resource != null) 'resource': resource!,
      if (prompt != null) 'prompt': prompt,
      if (organization != null) 'organization': organization,
      if (connection != null) 'connection': connection,
      if (loginHint != null) 'login_hint': loginHint,
    };
    return Uri.parse('$issuer/oidc/authorize').replace(queryParameters: params);
  }

  Future<KlavoSession> signIn({
    String? prompt,
    String? organization,
    String? connection,
    String? loginHint,
  }) async {
    final pkce = KlavoPkce.generate();
    final useLoopback =
        preferLoopbackOnDesktop && (Platform.isWindows || Platform.isLinux);

    if (useLoopback) {
      final listener = KlavoLoopbackListener(appName: appName);
      late String boundRedirect;
      final callbackUri = await listener.waitForCallback(
        onReady: (Uri uri) async {
          boundRedirect = uri.toString();
          final authUrl = buildAuthorizeUri(
            pkce: pkce,
            redirectUriOverride: boundRedirect,
            prompt: prompt,
            organization: organization,
            connection: connection,
            loginHint: loginHint,
          );
          final launched = await launchUrl(
            authUrl,
            mode: LaunchMode.externalApplication,
          );
          if (!launched) {
            throw KlavoException(
              'Unable to open system browser for authentication.',
              code: 'launch_failed',
            );
          }
        },
      );
      return handleCallback(
        callbackUri: callbackUri,
        expectedState: pkce.state,
        codeVerifier: pkce.verifier,
        expectedNonce: pkce.nonce,
        redirectUriOverride: boundRedirect,
      );
    }

    final authUrl = buildAuthorizeUri(
      prompt: prompt,
      organization: organization,
      connection: connection,
      loginHint: loginHint,
      pkce: pkce,
    );
    final callbackScheme = Uri.parse(redirectUri).scheme;
    final result = await FlutterWebAuth2.authenticate(
      url: authUrl.toString(),
      callbackUrlScheme: callbackScheme,
    );
    return handleCallback(
      callbackUri: Uri.parse(result),
      expectedState: pkce.state,
      codeVerifier: pkce.verifier,
      expectedNonce: pkce.nonce,
    );
  }

  Future<KlavoSession> signUp({String? organization}) =>
      signIn(prompt: 'create', organization: organization);

  /// Enforces exact RFC 9207 `iss`, constant-time `state`, and optional fail-closed OIDC `nonce`.
  Future<KlavoSession> handleCallback({
    required Uri callbackUri,
    required String expectedState,
    required String codeVerifier,
    String? expectedNonce,
    List<String>? scopes,
    String? redirectUriOverride,
  }) async {
    final iss = callbackUri.queryParameters['iss'];
    if (iss == null || iss != issuer) {
      throw KlavoException(
        'Invalid or missing RFC 9207 iss parameter (expected $issuer).',
        code: 'invalid_issuer',
      );
    }
    final actualState = callbackUri.queryParameters['state'];
    if (actualState == null ||
        !_constantTimeEquals(actualState, expectedState)) {
      throw KlavoException('OAuth state mismatch.', code: 'state_mismatch');
    }
    final err = callbackUri.queryParameters['error'];
    if (err != null) {
      throw KlavoException(
        callbackUri.queryParameters['error_description'] ?? err,
        code: err,
      );
    }
    final code = callbackUri.queryParameters['code'];
    if (code == null || code.isEmpty) {
      throw KlavoException('Missing authorization code.', code: 'missing_code');
    }

    final session = await _exchangeToken(
      {
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': redirectUriOverride ?? redirectUri,
        'client_id': clientId,
        'code_verifier': codeVerifier,
        if (resource != null) 'resource': resource!,
      },
      expectedNonce: expectedNonce,
      scopes: scopes,
    );
    _cachedSession = session;
    await storage.save(session);
    return session;
  }

  /// Single-flight access token getter coalescing concurrent refreshes into ONE HTTP call.
  Future<String> getValidAccessToken({bool forceRefresh = false}) async {
    final current = _cachedSession ?? await hydrate();
    if (!forceRefresh && current != null && current.isFresh()) {
      return current.accessToken;
    }
    if (_inFlightRefresh != null) {
      return (await _inFlightRefresh!).accessToken;
    }
    if (current?.refreshToken == null) {
      throw KlavoException(
        'No refresh token available.',
        code: 'no_refresh_token',
      );
    }

    final future = _exchangeToken({
      'grant_type': 'refresh_token',
      'refresh_token': current!.refreshToken!,
      'client_id': clientId,
      if (resource != null) 'resource': resource!,
    }, fallbackRefresh: current.refreshToken);
    _inFlightRefresh = future;
    try {
      final updated = await future;
      _cachedSession = updated;
      await storage.save(updated);
      return updated.accessToken;
    } on KlavoException catch (err) {
      if (_terminalRefreshErrors.contains(err.code)) {
        _cachedSession = null;
        await storage.clear();
      }
      rethrow;
    } finally {
      _inFlightRefresh = null;
    }
  }

  Future<KlavoSession> switchOrganization(String slugOrId) async {
    _validateOrgSlug(slugOrId);
    while (_inFlightRefresh != null) {
      try {
        await _inFlightRefresh;
      } catch (_) {}
    }
    final current = _cachedSession ?? await hydrate();
    if (current?.refreshToken == null) {
      throw KlavoException(
        'No refresh token available.',
        code: 'no_refresh_token',
      );
    }
    final future = _exchangeToken({
      'grant_type': 'refresh_token',
      'refresh_token': current!.refreshToken!,
      'client_id': clientId,
      'organization': slugOrId,
      if (resource != null) 'resource': resource!,
    }, fallbackRefresh: current.refreshToken);
    _inFlightRefresh = future;
    try {
      final updated = await future;
      _cachedSession = updated;
      await storage.save(updated);
      return updated;
    } finally {
      _inFlightRefresh = null;
    }
  }

  Future<void> signOut() async {
    while (_inFlightRefresh != null) {
      try {
        await _inFlightRefresh;
      } catch (_) {}
    }
    final refresh = (_cachedSession ?? await hydrate())?.refreshToken;
    if (refresh != null) {
      try {
        await _http
            .post(
              Uri.parse('$issuer/oidc/revoke'),
              body: {'token': refresh, 'client_id': clientId},
            )
            .timeout(requestTimeout);
      } catch (_) {}
    }
    _cachedSession = null;
    await storage.clear();
  }

  /// Build the branded hosted `/flows/account/` URL for passkeys, MFA, sessions & privacy.
  Uri accountPortalUri({String? returnTo}) {
    final params = <String, String>{
      'client_id': clientId,
      if (returnTo != null && returnTo.isNotEmpty) 'return_to': returnTo,
    };
    return Uri.parse('$issuer/flows/account/').replace(queryParameters: params);
  }

  /// Build the branded hosted `/flows/org/` (or `/flows/org/<slug>/`) workspace portal URL.
  Uri orgPortalUri({String? orgSlug, String? returnTo}) {
    String path = '/flows/org/';
    if (orgSlug != null && orgSlug.isNotEmpty) {
      _validateOrgSlug(orgSlug);
      path = '/flows/org/${Uri.encodeComponent(orgSlug)}/';
    }
    final params = <String, String>{
      'client_id': clientId,
      if (returnTo != null && returnTo.isNotEmpty) 'return_to': returnTo,
    };
    return Uri.parse('$issuer$path').replace(queryParameters: params);
  }

  Future<KlavoDeviceAuthorization> startDeviceAuthorization({
    String? scopeOverride,
  }) async {
    final resp = await _sendNoRedirect(
      'POST',
      Uri.parse('$issuer/oidc/device_authorization'),
      formBody: {
        'client_id': clientId,
        'scope': scopeOverride ?? scope,
        if (resource != null) 'resource': resource!,
      },
    );
    final data = _decodeJsonMap(resp.body, resp.statusCode);
    if (resp.statusCode >= 400) {
      throw KlavoException(
        (data['error_description'] ??
                data['error'] ??
                'HTTP ${resp.statusCode}')
            .toString(),
        code: data['error']?.toString(),
      );
    }
    return KlavoDeviceAuthorization.fromJson(data);
  }

  Future<KlavoSession> pollDeviceToken(KlavoDeviceAuthorization auth) async {
    var interval = auth.interval;
    final deadline = DateTime.now().add(Duration(seconds: auth.expiresIn));
    while (DateTime.now().isBefore(deadline)) {
      final resp = await _sendNoRedirect(
        'POST',
        Uri.parse('$issuer/oidc/token'),
        formBody: {
          'grant_type': 'urn:ietf:params:oauth:grant-type:device_code',
          'device_code': auth.deviceCode,
          'client_id': clientId,
        },
      );
      final data = _decodeJsonMap(resp.body, resp.statusCode);
      if (resp.statusCode >= 200 && resp.statusCode < 300) {
        final session = _toSession(data, null);
        _cachedSession = session;
        await storage.save(session);
        return session;
      }
      final err = data['error']?.toString() ?? '';
      if (err == 'authorization_pending') {
        await Future<void>.delayed(Duration(seconds: interval));
        continue;
      }
      if (err == 'slow_down') {
        interval += 5;
        await Future<void>.delayed(Duration(seconds: interval));
        continue;
      }
      throw KlavoException(
        data['error_description']?.toString() ?? err,
        code: err,
      );
    }
    throw KlavoException(
      'Device authorization expired.',
      code: 'expired_token',
    );
  }

  Future<Map<String, dynamic>> orgRequest(
    String path, {
    String method = 'GET',
    Map<String, dynamic>? body,
  }) async {
    if (!path.startsWith('/') || path.startsWith('//') || path.contains('\\')) {
      throw KlavoException(
        'API path must start with a single "/".',
        code: 'invalid_path',
      );
    }
    final resolved = _issuerUri.resolve(path);
    if (resolved.scheme != _issuerUri.scheme ||
        resolved.host != _issuerUri.host ||
        resolved.port != _issuerUri.port) {
      throw KlavoException(
        'API path must remain on the configured issuer origin.',
        code: 'invalid_origin',
      );
    }
    final token = await getValidAccessToken();
    final headers = {
      'Authorization': 'Bearer $token',
      'Accept': 'application/json',
      if (body != null) 'Content-Type': 'application/json',
    };
    final resp = await _sendNoRedirect(
      method.toUpperCase(),
      resolved,
      headers: headers,
      jsonBody: body != null ? jsonEncode(body) : null,
    );
    final parsed = _decodeJsonMap(resp.body, resp.statusCode);
    if (resp.statusCode >= 400) {
      throw KlavoException(
        (parsed['error_description'] ??
                parsed['error'] ??
                'HTTP ${resp.statusCode}')
            .toString(),
        code: parsed['error']?.toString(),
      );
    }
    return parsed;
  }

  Future<http.Response> _sendNoRedirect(
    String method,
    Uri uri, {
    Map<String, String>? headers,
    Map<String, String>? formBody,
    String? jsonBody,
  }) async {
    final req = http.Request(method, uri)..followRedirects = false;
    if (headers != null) req.headers.addAll(headers);
    if (formBody != null) req.bodyFields = formBody;
    if (jsonBody != null) req.body = jsonBody;
    final streamed = await _http.send(req).timeout(requestTimeout);
    return http.Response.fromStream(streamed).timeout(requestTimeout);
  }

  Map<String, dynamic> _decodeJsonMap(String raw, int statusCode) {
    if (raw.isEmpty) return <String, dynamic>{};
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) return decoded;
      return <String, dynamic>{'data': decoded};
    } on FormatException catch (exc) {
      throw KlavoException(
        'Invalid JSON response (HTTP $statusCode): ${exc.message}',
        code: 'invalid_json',
      );
    }
  }

  Future<KlavoSession> _exchangeToken(
    Map<String, String> form, {
    String? fallbackRefresh,
    String? expectedNonce,
    List<String>? scopes,
  }) async {
    final resp = await _sendNoRedirect(
      'POST',
      Uri.parse('$issuer/oidc/token'),
      formBody: form,
    );
    final data = _decodeJsonMap(resp.body, resp.statusCode);
    if (resp.statusCode >= 400) {
      throw KlavoException(
        (data['error_description'] ??
                data['error'] ??
                'HTTP ${resp.statusCode}')
            .toString(),
        code: data['error']?.toString(),
      );
    }
    if (expectedNonce != null && expectedNonce.isNotEmpty) {
      final effectiveScopes =
          scopes ??
          scope
              .split(RegExp(r'\s+'))
              .where((s) => s.isNotEmpty)
              .toList(growable: false);
      if (effectiveScopes.contains('openid')) {
        final rawIdToken = data['id_token'];
        if (rawIdToken is! String || rawIdToken.isEmpty) {
          throw KlavoException(
            'Missing id_token in authorization_code response.',
            code: 'missing_id_token',
          );
        }
        _verifyIdTokenNonce(rawIdToken, expectedNonce);
      } else if (data['id_token'] is String &&
          (data['id_token'] as String).isNotEmpty) {
        _verifyIdTokenNonce(data['id_token'] as String, expectedNonce);
      }
    }
    return _toSession(data, fallbackRefresh);
  }

  void _verifyIdTokenNonce(String idToken, String expectedNonce) {
    final parts = idToken.split('.');
    if (parts.length != 3) {
      throw KlavoException('Malformed id_token JWT.', code: 'invalid_id_token');
    }
    Map<String, dynamic> claims;
    try {
      final decoded = utf8.decode(KlavoPkce.base64UrlDecodeNoPad(parts[1]));
      final obj = jsonDecode(decoded);
      if (obj is! Map<String, dynamic>) {
        throw const FormatException('id_token payload must be a JSON object');
      }
      claims = obj;
    } catch (_) {
      throw KlavoException('Malformed id_token JWT.', code: 'invalid_id_token');
    }
    final actualNonce = claims['nonce'];
    if (actualNonce is! String ||
        !_constantTimeEquals(actualNonce, expectedNonce)) {
      throw KlavoException(
        'OIDC id_token nonce mismatch.',
        code: 'nonce_mismatch',
      );
    }
  }

  KlavoSession _toSession(Map<String, dynamic> data, String? fallbackRefresh) {
    final accessToken = data['access_token'] as String;
    final expiresIn = (data['expires_in'] as num?)?.toInt() ?? 3600;
    return KlavoSession(
      accessToken: accessToken,
      refreshToken: (data['refresh_token'] as String?) ?? fallbackRefresh,
      expiresAt: DateTime.now().toUtc().add(Duration(seconds: expiresIn)),
      scope: data['scope'] as String?,
      principal: KlavoPrincipal.decodeUnsafe(accessToken),
    );
  }
}
