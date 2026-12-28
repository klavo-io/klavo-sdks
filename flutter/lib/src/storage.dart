import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'principal.dart';

abstract interface class KlavoTokenStorage {
  Future<void> save(KlavoSession session);
  Future<KlavoSession?> load();
  Future<void> clear();
}

/// Deterministic in-memory storage for headless unit tests and previews.
class InMemoryKlavoTokenStorage implements KlavoTokenStorage {
  InMemoryKlavoTokenStorage([this._session]);

  KlavoSession? _session;

  @override
  Future<void> save(KlavoSession session) async {
    _session = session;
  }

  @override
  Future<KlavoSession?> load() async => _session;

  @override
  Future<void> clear() async {
    _session = null;
  }
}

/// Hardware-backed secure storage built on flutter_secure_storage ^11.2.0.
///
/// Uses modern AndroidOptions(storageNamespace: ...) (RSA-OAEP + AES-GCM)
/// without removed v10 parameters.
class KlavoSecureTokenStorage implements KlavoTokenStorage {
  KlavoSecureTokenStorage({
    String namespace = 'io.klavo.sdk',
    this.storageKey = 'klavo_session',
    FlutterSecureStorage? storage,
  }) : _storage =
           storage ??
           FlutterSecureStorage(
             aOptions: AndroidOptions(storageNamespace: namespace),
             iOptions: const IOSOptions(
               accessibility: KeychainAccessibility.first_unlock_this_device,
             ),
             mOptions: const MacOsOptions(
               accessibility: KeychainAccessibility.first_unlock_this_device,
             ),
           );

  final FlutterSecureStorage _storage;
  final String storageKey;

  @override
  Future<void> save(KlavoSession session) async {
    await _storage.write(key: storageKey, value: jsonEncode(session.toJson()));
  }

  @override
  Future<KlavoSession?> load() async {
    final String? raw;
    try {
      raw = await _storage.read(key: storageKey);
    } on PlatformException {
      await clear();
      return null;
    }
    if (raw == null || raw.isEmpty) return null;
    try {
      final map = jsonDecode(raw);
      if (map is! Map<String, dynamic>) {
        await clear();
        return null;
      }
      return KlavoSession.fromJson(map);
    } catch (_) {
      await clear();
      return null;
    }
  }

  @override
  Future<void> clear() async {
    await _storage.delete(key: storageKey);
  }
}
