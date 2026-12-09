// EXAMPLE ONLY. Registers this device with the AttestKit example server, then signs a request.
// Run the server from examples/server-node and point the URL field at it.
import 'dart:convert';
import 'dart:io' show Platform;

import 'package:attestkit_flutter/attestkit_flutter.dart';
import 'package:material_ui/material_ui.dart';
import 'package:http/http.dart' as http;

void main() => runApp(const MaterialApp(home: ExamplePage()));

class ExamplePage extends StatefulWidget {
  const ExamplePage({super.key});

  @override
  State<ExamplePage> createState() => _ExamplePageState();
}

class _ExamplePageState extends State<ExamplePage> {
  final _server = TextEditingController(text: 'http://10.0.2.2:8080');
  final _userId = TextEditingController(text: 'demo-user');
  String _log = '';
  // iOS App Attest key ID (keep it in secure storage in a real app).
  String? _keyId;
  static const _alias = 'attestkit-device-key';

  void _append(String line) => setState(() => _log = '$line\n$_log');

  Future<Map<String, dynamic>> _post(
    String path, [
    Map<String, Object?> body = const {},
  ]) async {
    final res = await http.post(
      Uri.parse('${_server.text}$path'),
      headers: {'content-type': 'application/json'},
      body: jsonEncode(body),
    );
    final json = jsonDecode(res.body) as Map<String, dynamic>;
    _append('$path -> ${res.statusCode} ${jsonEncode(json)}');
    return json;
  }

  Future<void> _run(Future<void> Function() action) async {
    try {
      await action();
    } on AttestKitException catch (e) {
      _append('AttestKit error ${e.code}: ${e.message}');
    } catch (e) {
      _append('Error: $e');
    }
  }

  Future<void> _register() => _run(() async {
    final c = await _post('/v1/challenge');
    if (Platform.isAndroid) {
      final chain = await AttestKitAndroid.generateAttestedKey(
        _alias,
        c['challenge'] as String,
      );
      await _post('/v1/android/register', {
        'userId': _userId.text,
        'challengeId': c['challengeId'],
        'certificateChain': chain,
      });
    } else if (await AttestKitIos.isAppAttestSupported()) {
      _keyId = await AttestKitIos.generateKey();
      final attestation = await AttestKitIos.attestKey(
        _keyId!,
        c['challenge'] as String,
      );
      await _post('/v1/ios/register', {
        'userId': _userId.text,
        'challengeId': c['challengeId'],
        'keyId': _keyId,
        'attestation': attestation,
      });
    } else {
      _append('App Attest is not supported here (Simulator?)');
    }
  });

  Future<void> _sign() => _run(() async {
    final body = jsonEncode({
      'payee': 'X',
      'amount': 100,
      'at': DateTime.now().toIso8601String(),
    });
    final c = await _post('/v1/challenge');
    if (Platform.isAndroid) {
      final signature = await AttestKitAndroid.signRequest(
        _alias,
        body,
        c['challenge'] as String,
      );
      await _post('/v1/android/verify', {
        'userId': _userId.text,
        'challengeId': c['challengeId'],
        'body': body,
        'signature': signature,
      });
    } else if (_keyId != null) {
      final assertion = await AttestKitIos.generateAssertion(
        _keyId!,
        body,
        c['challenge'] as String,
      );
      await _post('/v1/ios/verify', {
        'userId': _userId.text,
        'challengeId': c['challengeId'],
        'body': body,
        'assertion': assertion,
      });
    } else {
      _append('Register first');
    }
  });

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('AttestKit example')),
    body: Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          TextField(
            controller: _server,
            decoration: const InputDecoration(labelText: 'Example server URL'),
          ),
          TextField(
            controller: _userId,
            decoration: const InputDecoration(labelText: 'User ID'),
          ),
          const SizedBox(height: 12),
          FilledButton(
            onPressed: _register,
            child: const Text('1. Register this device'),
          ),
          const SizedBox(height: 8),
          FilledButton(
            onPressed: _sign,
            child: const Text('2. Sign a request'),
          ),
          const SizedBox(height: 12),
          Expanded(child: SingleChildScrollView(child: SelectableText(_log))),
        ],
      ),
    ),
  );
}
