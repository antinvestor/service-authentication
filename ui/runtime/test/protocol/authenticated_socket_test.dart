import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:antinvestor_auth_runtime/src/config/auth_config.dart';
import 'package:antinvestor_auth_runtime/src/config/resolve_config.dart';
import 'package:antinvestor_auth_runtime/src/errors/auth_error.dart';
import 'package:antinvestor_auth_runtime/src/models/token_set.dart';
import 'package:antinvestor_auth_runtime/src/protocol/api_proxy.dart';
import 'package:antinvestor_auth_runtime/src/protocol/dpop.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

class _Tokens implements TokenProvider {
  _Tokens({this.type = TokenType.bearer});

  final TokenType type;
  String access = 'stale';
  int forced = 0;

  @override
  Future<TokenSnapshot> ensureFresh({bool force = false}) async {
    if (force) {
      forced++;
      access = 'fresh';
    }
    return TokenSnapshot(accessToken: access, tokenType: type);
  }

  @override
  void onRefresh() {}
}

void main() {
  late HttpServer server;
  late ResolvedConfig cfg;
  late List<HttpHeaders> handshakes;
  // Decides each handshake: null accepts, a status refuses.
  late int? Function(HttpHeaders headers) refuse;

  setUp(() async {
    handshakes = [];
    refuse = (_) => null;
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((req) async {
      handshakes.add(req.headers);
      final status = refuse(req.headers);
      if (status != null) {
        req.response.statusCode = status;
        await req.response.close();
        return;
      }
      final ws = await WebSocketTransformer.upgrade(req);
      ws.add(Uint8List.fromList([1]));
      ws.listen((m) => ws.add(m as List<int>));
    });
    cfg = resolveConfig(
      AuthConfig(
        clientId: 'c',
        idpBaseUrl: 'https://idp.example.com',
        apiBaseUrl: 'http://localhost:${server.port}',
        redirectScheme: 'com.example.app',
      ),
    );
  });

  tearDown(() => server.close(force: true));

  DpopContext ctx() => makeDpopContext(generateDpopKeyPair());

  test('carries messages both ways while the connection stays open', () async {
    final tokens = _Tokens();
    final socket = await ApiProxy().connect(
      cfg,
      ctx(),
      tokens,
      path: 'http://localhost:${server.port}/live',
      headers: {'X-Extra': 'yes'},
    );
    final it = StreamIterator(socket.incoming);
    expect(await it.moveNext(), isTrue);
    expect(it.current, [1]);
    socket.add([7, 8]);
    expect(await it.moveNext(), isTrue);
    expect(it.current, [7, 8]);
    socket.add([9]);
    expect(await it.moveNext(), isTrue);
    expect(it.current, [9]);
    await socket.close();
    expect(await it.moveNext(), isFalse);
    expect(
      handshakes.single.value(HttpHeaders.authorizationHeader),
      'Bearer stale',
    );
    expect(handshakes.single.value('x-extra'), 'yes');
    // Sending after close is ignored, not an error.
    socket.add([1]);
  });

  test('a refused handshake refreshes the token and tries once more', () async {
    refuse = (h) =>
        h.value(HttpHeaders.authorizationHeader) == 'Bearer fresh' ? null : 401;
    final tokens = _Tokens();
    final socket = await ApiProxy().connect(cfg, ctx(), tokens, path: '/live');
    expect(tokens.forced, 1);
    expect(handshakes, hasLength(2));
    await socket.close();
  });

  test('a handshake refused twice surfaces as unauthorized', () async {
    refuse = (_) => 401;
    await expectLater(
      ApiProxy().connect(cfg, ctx(), _Tokens(), path: '/live'),
      throwsA(
        isA<AuthError>().having(
          (e) => e.code,
          'code',
          AuthErrorCode.apiUnauthorized,
        ),
      ),
    );
    expect(handshakes, hasLength(2));
  });

  test('another refusal keeps its meaning and is not retried', () async {
    refuse = (_) => 503;
    await expectLater(
      ApiProxy().connect(cfg, ctx(), _Tokens(), path: '/live'),
      throwsA(
        isA<AuthError>().having(
          (e) => e.code,
          'code',
          AuthErrorCode.apiServerError,
        ),
      ),
    );
    expect(handshakes, hasLength(1));
  });

  test('a DPoP session proves the handshake', () async {
    final socket = await ApiProxy().connect(
      cfg,
      ctx(),
      _Tokens(type: TokenType.dpop),
      path: '/live',
    );
    expect(
      handshakes.single.value(HttpHeaders.authorizationHeader),
      'DPoP stale',
    );
    expect(handshakes.single.value('dpop'), isNotEmpty);
    await socket.close();
  });

  test('an unreachable server is a network error', () async {
    await server.close(force: true);
    await expectLater(
      ApiProxy().connect(cfg, ctx(), _Tokens(), path: '/live'),
      throwsA(
        isA<AuthError>().having(
          (e) => e.code,
          'code',
          AuthErrorCode.networkError,
        ),
      ),
    );
  });

  test('send returns an error response that fetch would throw', () async {
    final client = MockClient(
      (_) async => http.Response('{"code":"not_found"}', 404),
    );
    final proxy = ApiProxy(client: client);
    final res = await proxy.send(
      cfg,
      ctx(),
      _Tokens(),
      path: '/x',
      method: 'POST',
    );
    expect(res.status, 404);
    expect(String.fromCharCodes(res.body), '{"code":"not_found"}');
    await expectLater(
      proxy.fetch(cfg, ctx(), _Tokens(), path: '/x', method: 'POST'),
      throwsA(isA<AuthError>()),
    );
  });
}
