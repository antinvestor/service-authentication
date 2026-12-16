import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:antinvestor_auth_runtime/src/protocol/authenticated_socket.dart';

Future<AuthenticatedSocket> connectSocket(
  Uri uri, {
  required Map<String, String> headers,
  required Duration timeout,
  Duration? pingInterval,
}) async {
  final opening = WebSocket.connect(
    uri.toString(),
    headers: headers,
    // Messages are protobuf or ciphertext; neither compresses, and a
    // compressor per connection costs the server memory.
    compression: CompressionOptions.compressionOff,
  );
  final WebSocket socket;
  try {
    socket = await opening.timeout(timeout);
  } on WebSocketException catch (err) {
    throw SocketRefusedException(err.message, status: err.httpStatusCode);
  } on TimeoutException {
    // The handshake may still succeed later; do not leak that connection.
    opening.then((late) => late.close(), onError: (Object _) {}).ignore();
    rethrow;
  }
  socket.pingInterval = pingInterval;
  return _IoSocket(socket);
}

class _IoSocket implements AuthenticatedSocket {
  _IoSocket(this._socket);

  final WebSocket _socket;

  @override
  late final Stream<Uint8List> incoming = _socket.map(
    (message) => switch (message) {
      final Uint8List bytes => bytes,
      final List<int> bytes => Uint8List.fromList(bytes),
      final String text => utf8.encode(text),
      _ => throw StateError('unexpected socket message'),
    },
  );

  @override
  void add(List<int> message) {
    if (_socket.readyState == WebSocket.open) _socket.add(message);
  }

  @override
  int? get closeCode => _socket.closeCode;

  @override
  Future<void> close([int? code, String? reason]) async {
    await _socket.close(code, reason);
  }
}
