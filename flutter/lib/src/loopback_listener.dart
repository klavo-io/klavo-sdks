import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// Pure-Dart RFC 8252 ephemeral loopback callback listener for Windows/Linux/macOS desktop apps.
class KlavoLoopbackListener {
  KlavoLoopbackListener({
    this.appName = 'Klavo App',
    this.callbackPath = '/callback',
    this.timeout = const Duration(seconds: 180),
  });

  final String appName;
  final String callbackPath;
  final Duration timeout;

  HttpServer? _server;

  Uri? get redirectUri => _server == null
      ? null
      : Uri.parse('http://127.0.0.1:${_server!.port}$callbackPath');

  /// Bind `127.0.0.1:0`, expose the ephemeral redirect URI, and wait for one callback request.
  Future<Uri> waitForCallback({
    required FutureOr<void> Function(Uri redirectUri) onReady,
  }) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    _server = server;
    final completer = Completer<Uri>();
    final uri = Uri.parse('http://127.0.0.1:${server.port}$callbackPath');

    final timer = Timer(timeout, () {
      if (!completer.isCompleted) {
        completer.completeError(
          TimeoutException('Timed out waiting for OAuth loopback callback.'),
        );
      }
    });

    try {
      server.listen((HttpRequest req) async {
        if (req.uri.path != callbackPath) {
          req.response
            ..statusCode = HttpStatus.notFound
            ..write('Not Found');
          await req.response.close();
          return;
        }
        final escapedName = const HtmlEscape().convert(appName);
        req.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType.html
          ..headers.set('Cache-Control', 'no-store, private')
          ..headers.set('Referrer-Policy', 'no-referrer')
          ..write(
            '<!DOCTYPE html><html><body style="font-family:system-ui;padding:48px;text-align:center;">'
            '<h2>Signed in to $escapedName</h2>'
            '<p>You may close this browser tab and return to the application.</p>'
            '</body></html>',
          );
        await req.response.close();
        if (!completer.isCompleted) {
          completer.complete(
            Uri.parse('http://127.0.0.1:${server.port}${req.uri}'),
          );
        }
      });
      await onReady(uri);
      return await completer.future;
    } finally {
      timer.cancel();
      await server.close(force: true);
      _server = null;
    }
  }
}
