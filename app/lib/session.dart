import 'dart:convert';
import 'dart:io';
import 'package:o01_feasibility/execution.dart';

Object? freeze(Object? value) {
  if (value is Map) return Map<String, Object?>.unmodifiable(value.map((k,v) => MapEntry(k as String, freeze(v))));
  if (value is List) return List<Object?>.unmodifiable(value.map(freeze));
  if (value == null || value is String || value is num || value is bool) return value;
  throw ArgumentError('Non JSON value');
}
typedef Snapshot = Map<String,Object?>;
Future<Directory> initializeWorkspace(Future<Directory> Function() provider) async {
  final support = await provider();
  return Directory('${support.path}${Platform.pathSeparator}o01-feasibility').create(recursive:true);
}
class Session {
  final Supervisor _supervisor;
  final Directory root;
  final Duration deadline;
  final Future<Snapshot> Function(ExecutionContext)? testWorker;
  final void Function()? testFinalize;
  bool _active = false;
  bool _blocked = false;
  Session(this.root, {Supervisor? supervisor, this.deadline = const Duration(seconds:60), this.testWorker, this.testFinalize}) : _supervisor = supervisor ?? Supervisor();
  bool get busy => _active || _blocked || _supervisor.busy;
  Future<void> run(String name, String mode, void Function(Snapshot) publish) async {
    if (busy) throw StateError('Session occupied');
    _active = true;
    try {
      var result = await _supervisor.start(name, mode, root, deadline:deadline, testWorker:testWorker, testFinalize:testFinalize);
      final exceeded = result['status'] == 'unresolved';
      if (exceeded) {
        publish(freeze({...result,'deadlineExceeded':true}) as Snapshot);
        result = await _supervisor.completion!;
      }
      publish(freeze({...result, 'deadlineExceeded': exceeded}) as Snapshot);
    } catch (_) {
      _blocked = true;
      rethrow;
    } finally { _active = false; }
  }
  String encode(Snapshot snapshot) => const JsonEncoder.withIndent('  ').convert({'format': 'o01-4B2-v1', 'formatVersion':1, 'reference': 'R3.1', 'adapter':'4B.2B', 'environment':{'os':Platform.operatingSystem,'osVersion':Platform.operatingSystemVersion,'dart':Platform.version}, 'result': snapshot});
}
