import 'dart:async';
import 'dart:typed_data';

import 'package:antinvestor_auth_runtime/src/protocol/authenticated_socket_stub.dart'
    if (dart.library.io) 'package:antinvestor_auth_runtime/src/protocol/authenticated_socket_io.dart';

/// A two-way binary connection opened with the session's credentials.
///
/// The credentials travel on the opening handshake only; the caller sees
/// messages, never the token.
abstract class AuthenticatedSocket {
  /// Messages from the server, in order. Single-subscription. Closes when
  /// the connection ends, with an error when it ended abnormally.
  Stream<Uint8List> get incoming;

  /// Sends one binary message. A no-op once the connection is closed.
  void add(List<int> message);

  /// The close code, once [incoming] has ended.
  int? get closeCode;

  /// Closes the connection. Safe to call more than once.
  Future<void> close([int? code, String? reason]);
}

/// The server answered the opening handshake with something other than
/// `101 Switching Protocols`.
class SocketRefusedException implements Exception {
  const SocketRefusedException(this.message, {this.status});

  final String message;

  /// The HTTP status of the refusal, when the server gave one.
  final int? status;

  @override
  String toString() => 'SocketRefusedException($status): $message';
}

/// Opens the transport. [uri] is `ws` or `wss`.
typedef SocketConnector =
    Future<AuthenticatedSocket> Function(
      Uri uri, {
      required Map<String, String> headers,
      required Duration timeout,
      Duration? pingInterval,
    });

/// The platform's connector. Browsers cannot set the `Authorization` header
/// on a WebSocket handshake, so on the web it throws [UnsupportedError].
const SocketConnector defaultSocketConnector = connectSocket;
