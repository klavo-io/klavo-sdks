import 'package:flutter/widgets.dart';

import 'client.dart';
import 'principal.dart';

class KlavoAuthController extends ChangeNotifier {
  KlavoAuthController(this.client);

  final KlavoClient client;
  bool isLoading = true;
  KlavoSession? get session => client.currentSession;
  KlavoPrincipal? get principal => session?.principal;
  bool get isAuthenticated => session != null;

  Future<void> hydrate() async {
    isLoading = true;
    notifyListeners();
    await client.hydrate();
    isLoading = false;
    notifyListeners();
  }

  Future<void> signIn({String? organization}) async {
    await client.signIn(organization: organization);
    notifyListeners();
  }

  Future<void> switchOrganization(String slugOrId) async {
    await client.switchOrganization(slugOrId);
    notifyListeners();
  }

  Future<void> signOut() async {
    await client.signOut();
    notifyListeners();
  }
}

class KlavoScope extends InheritedNotifier<KlavoAuthController> {
  const KlavoScope({
    super.key,
    required KlavoAuthController controller,
    required super.child,
  }) : super(notifier: controller);

  static KlavoAuthController of(BuildContext context) {
    final scope = context.dependOnInheritedWidgetOfExactType<KlavoScope>();
    assert(scope != null, 'No KlavoScope found in widget tree.');
    return scope!.notifier!;
  }
}

class KlavoAuthBuilder extends StatelessWidget {
  const KlavoAuthBuilder({
    super.key,
    required this.authenticated,
    required this.unauthenticated,
    this.loading,
  });

  final Widget Function(BuildContext context, KlavoSession session)
  authenticated;
  final WidgetBuilder unauthenticated;
  final WidgetBuilder? loading;

  @override
  Widget build(BuildContext context) {
    final ctrl = KlavoScope.of(context);
    if (ctrl.isLoading && loading != null) return loading!(context);
    final sess = ctrl.session;
    if (sess != null) return authenticated(context, sess);
    return unauthenticated(context);
  }
}

class RequireKlavoPermission extends StatelessWidget {
  const RequireKlavoPermission({
    super.key,
    required this.permission,
    required this.child,
    this.fallback = const SizedBox.shrink(),
  });

  final String permission;
  final Widget child;
  final Widget fallback;

  @override
  Widget build(BuildContext context) {
    final principal = KlavoScope.of(context).principal;
    if (principal != null && principal.hasPermission(permission)) return child;
    return fallback;
  }
}
