import 'package:antinvestor_auth_runtime/antinvestor_auth_runtime.dart';
import 'package:antinvestor_auth_runtime/src/config/resolve_config.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const base = AuthConfig(
    clientId: 'client',
    idpBaseUrl: 'https://idp.example/',
    apiBaseUrl: 'https://api.example',
    redirectScheme: 'app',
  );

  test('session namespace isolates stored tokens per business', () {
    final a = resolveConfig(
      const AuthConfig(
        clientId: 'client',
        idpBaseUrl: 'https://idp.example/',
        apiBaseUrl: 'https://api.example',
        redirectScheme: 'app',
        sessionNamespace: 'business:a',
      ),
    );
    final b = resolveConfig(
      const AuthConfig(
        clientId: 'client',
        idpBaseUrl: 'https://idp.example/',
        apiBaseUrl: 'https://api.example',
        redirectScheme: 'app',
        sessionNamespace: 'business:b',
      ),
    );
    expect(a.namespace, 'client::https://idp.example::business:a');
    expect(b.namespace, 'client::https://idp.example::business:b');
    expect(a.namespace, isNot(b.namespace));
    expect(resolveConfig(base).namespace, 'client::https://idp.example');
  });

  test('authorize params are carried on resolved config', () {
    final cfg = resolveConfig(
      const AuthConfig(
        clientId: 'client',
        idpBaseUrl: 'https://idp.example',
        apiBaseUrl: 'https://api.example',
        redirectScheme: 'app',
        authorizeParams: {'workspace_id': 'business-1'},
      ),
    );
    expect(cfg.authorizeParams['workspace_id'], 'business-1');
  });
}
