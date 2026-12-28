import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';

/// RFC 7636 PKCE S256 verifier/challenge generator + cryptographic state & nonce.
class KlavoPkce {
  const KlavoPkce({
    required this.verifier,
    required this.challenge,
    required this.state,
    required this.nonce,
  });

  final String verifier;
  final String challenge;
  final String state;
  final String nonce;

  static KlavoPkce generate() {
    final verifier = _randomUrlSafe(32);
    return KlavoPkce(
      verifier: verifier,
      challenge: challengeFor(verifier),
      state: _randomUrlSafe(24),
      nonce: _randomUrlSafe(24),
    );
  }

  static String challengeFor(String verifier) {
    final digest = sha256.convert(ascii.encode(verifier));
    return base64UrlNoPad(digest.bytes);
  }

  static String base64UrlNoPad(List<int> bytes) {
    return base64Url.encode(bytes).replaceAll('=', '');
  }

  static List<int> base64UrlDecodeNoPad(String value) {
    var normalized = value.replaceAll('-', '+').replaceAll('_', '/');
    while (normalized.length % 4 != 0) {
      normalized += '=';
    }
    return base64.decode(normalized);
  }

  static String _randomUrlSafe(int byteLength) {
    final rng = Random.secure();
    final bytes = List<int>.generate(byteLength, (_) => rng.nextInt(256));
    return base64UrlNoPad(bytes);
  }
}
