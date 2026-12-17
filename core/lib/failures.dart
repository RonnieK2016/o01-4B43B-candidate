class FailureRecord {
  final String stage;
  final Object error;
  final StackTrace stack;
  FailureRecord(this.stage, this.error, this.stack);
  Map<String, String> toJson() => {'stage':stage,'error':error.toString(),'stack':stack.toString()};
}
class FixtureFailure implements Exception {
  final FailureRecord? primary;
  final List<FailureRecord> cleanup;
  FixtureFailure(this.primary, this.cleanup);
  @override String toString() => 'Fixture failure: ${primary?.error}; cleanup: ${cleanup.map((e)=>e.error).join('; ')}';
}
// Preserve original cleanup ordering and stop-on-first-failure semantics.
void finishSync(FailureRecord? primary, void Function() cleanup, String stage) {
  try { cleanup(); } catch(e,st) { throw FixtureFailure(primary,[FailureRecord(stage,e,st)]); }
}
Future<void> finishAsync(FailureRecord? primary, Future<void> Function() cleanup, String stage) async {
  try { await cleanup(); } catch(e,st) { throw FixtureFailure(primary,[FailureRecord(stage,e,st)]); }
}
