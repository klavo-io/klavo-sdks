// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:klavo_io/klavo_io.dart';

void main() {
  final client = KlavoClient(
    issuer: 'https://auth.klavo.io',
    clientId: 'YOUR_CLIENT_ID',
    redirectUri: 'https://auth.klavo.io/oidc/native-callback/YOUR_CLIENT_ID',
    appName: 'Klavo Example',
  );
  final controller = KlavoAuthController(client)..hydrate();
  runApp(KlavoScope(controller: controller, child: const ExampleApp()));
}

class ExampleApp extends StatelessWidget {
  const ExampleApp({super.key});

  @override
  Widget build(BuildContext context) {
    final controller = KlavoScope.of(context);
    return MaterialApp(
      home: Scaffold(
        appBar: AppBar(title: const Text('Klavo Example')),
        body: Center(
          child: KlavoAuthBuilder(
            loading: (_) => const CircularProgressIndicator(),
            unauthenticated: (_) => ElevatedButton(
              onPressed: () => controller.signIn(),
              child: const Text('Sign in with Klavo'),
            ),
            authenticated: (_, session) => Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  'Signed in as ${session.principal?.email ?? session.principal?.sub ?? "user"}',
                ),
                const SizedBox(height: 12),
                ElevatedButton(
                  onPressed: () => controller.signOut(),
                  child: const Text('Sign out'),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
