// Binds the UDP port the way each dart-apache HTTP/3 worker isolate does on
// Windows (lib/src/http3/h3_php_server.dart: reuseAddress: true,
// reusePort: !Platform.isWindows), once per worker, then sends one datagram
// from each of 200 client sockets (distinct source ports) and counts which
// worker socket received each.
import 'dart:async';
import 'dart:io';

Future<void> main(List<String> args) async {
  final workers = args.isNotEmpty ? int.parse(args[0]) : 4;
  final first = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0,
      reuseAddress: true, reusePort: !Platform.isWindows);
  final port = first.port;
  final sockets = <RawDatagramSocket>[first];
  for (var i = 1; i < workers; i++) {
    try {
      sockets.add(await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, port,
          reuseAddress: true, reusePort: !Platform.isWindows));
    } catch (e) {
      print('worker $i: bind failed: $e');
    }
  }
  print('${Platform.operatingSystem}: ${sockets.length} of $workers worker sockets bound to UDP $port');
  final counts = List<int>.filled(sockets.length, 0);
  for (var i = 0; i < sockets.length; i++) {
    sockets[i].listen((e) {
      if (e == RawSocketEvent.read) {
        while (sockets[i].receive() != null) {
          counts[i]++;
        }
      }
    });
  }
  for (var c = 0; c < 200; c++) {
    final client = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
    client.send([c & 0xff], InternetAddress.loopbackIPv4, port);
    client.close();
  }
  await Future<void>.delayed(const Duration(seconds: 1));
  print('datagrams received per worker socket: $counts (of 200)');
  for (final s in sockets) {
    s.close();
  }
}
