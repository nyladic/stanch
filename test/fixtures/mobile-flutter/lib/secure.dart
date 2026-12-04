import 'package:flutter_secure_storage/flutter_secure_storage.dart';

Future<void> save(String token) async {
  const storage = FlutterSecureStorage();
  await storage.write(key: 'auth_token', value: token);
}

HttpClient strict() {
  final client = HttpClient();
  client.badCertificateCallback = (X509Certificate cert, String host, int port) => false;
  return client;
}
