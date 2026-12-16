import 'package:antinvestor_auth_runtime/src/protocol/authenticated_socket.dart';

Future<AuthenticatedSocket> connectSocket(
  Uri uri, {
  required Map<String, String> headers,
  required Duration timeout,
  Duration? pingInterval,
}) => throw UnsupportedError(
  'authenticated sockets need dart:io: a browser cannot send the '
  'Authorization header on a WebSocket handshake',
);
