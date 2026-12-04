import 'dart:io';
import 'package:shared_preferences/shared_preferences.dart';

const String paymentSecret = String.fromEnvironment('PAYMENT_SECRET');
const String mapsKey = String.fromEnvironment('MAPS_PUBLIC_KEY');

Future<void> save(String token) async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.setString('auth_token', token);
  await prefs.setString('locale', 'en');
}

HttpClient lax() {
  final client = HttpClient();
  client.badCertificateCallback = (X509Certificate cert, String host, int port) => true;
  return client;
}
