import '../failures.dart';
import 'dart:io';
import 'package:sqlite3/sqlite3.dart';
import 'package:drift/native.dart';
import 'probe.dart' as p;
import 'security.dart' as s;

const ddl = [
  'CREATE TABLE reservation(id INTEGER PRIMARY KEY, token INTEGER NOT NULL) STRICT',
  'CREATE TABLE audit(n INTEGER NOT NULL) STRICT',
  'CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT NOT NULL) STRICT',
  "CREATE TRIGGER protect BEFORE INSERT ON items WHEN allowed(NEW.id,NEW.name) IS NOT 1 BEGIN SELECT RAISE(ABORT,'denied'); END",
];
const hostile = "CREATE TRIGGER hostile AFTER UPDATE ON reservation BEGIN INSERT INTO audit VALUES(1); SELECT RAISE(ABORT,'hostile executed'); END";
void check(bool ok,String why) => p.check(ok,why);
Future<void> run(Directory workspace) async {
  final dir=workspace.createTempSync('o01_res_');
  final path='${dir.path}/test.sqlite';
  final db=sqlite3.open(path);
  final ref=sqlite3.openInMemory();
  for(final sql in ddl) { ref.execute(sql); db.execute(sql); }
  final expected=s.snapshot(ref); ref.close();
  s.configure(db); db.execute('INSERT INTO reservation VALUES(1,0)');
  final other=sqlite3.open(path); other.execute('PRAGMA busy_timeout=0');
  db.execute('PRAGMA busy_timeout=0');
  List<Object?>? grant;
  var calls=0, attempts=0, reservationCalls=0, verifications=0;
  db.createFunction(functionName:'allowed',argumentCount:const AllowedArgumentCount(2),deterministic:false,directOnly:false,function:(args){
    calls++; final g=grant; return g!=null && p.equal(g[0],args[0]) && p.equal(g[1],args[1]) ? 1:0;
  });
  final app=p.ProbeDb(NativeDatabase.opened(db));
  final passed=<String>{};
  void pass(String id) { check(passed.add(id),'duplicate'); print('PASS $id'); }
  Future<int> scalar(String sql,String col) async => (await app.customSelect(sql).getSingle()).read<int>(col);
  Future<void> verify() async {
    // Explicit Drift-routed read pins the main database snapshot before raw catalog inspection.
    await app.customSelect('SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name').get();
    s.verify(db,expected); verifications++;
  }
  Future<void> clean() async {
    check(calls==0,'authorization unexpectedly used');
    check(await scalar('PRAGMA trusted_schema','trusted_schema')==0,'trust not reset');
    check(await scalar('SELECT count(*) AS n FROM audit','n')==0,'audit mutated');
  }
  Future<void> attempt({void Function()? between,void Function()? after}) async {
    attempts++;
    await app.transaction(() async {
      await verify();
      between?.call();
      reservationCalls++;
      await app.customStatement('UPDATE main.reservation SET token=token WHERE id=1');
      check(await scalar('SELECT changes() AS n','n')==1,'reservation count');
      await verify();
      after?.call();
      await scalar('SELECT count(*) AS n FROM items','n');
    });
  }
  Future<void> schemaRejected() async {
    try { await attempt(); } on s.Rejected catch(e) { check(e.reason=='schema','wrong rejection'); return; }
    throw StateError('schema accepted');
  }
  FailureRecord? outerFailure;
  try {
    await app.customSelect('SELECT 1').get();
    print('OS ${Platform.operatingSystem} ${Platform.operatingSystemVersion}; Dart ${Platform.version}');
    for(final q in ['SELECT sqlite_version(), sqlite_source_id()','PRAGMA compile_options','PRAGMA journal_mode','PRAGMA foreign_keys','PRAGMA recursive_triggers','PRAGMA synchronous','PRAGMA trusted_schema']) { print('$q: ${db.select(q)}'); }
    await attempt(); check(verifications==2 && reservationCalls==1,'ordering'); pass('R2-01');
    other.execute(hostile);
    final before=reservationCalls;
    await schemaRejected(); check(reservationCalls==before,'reservation attempted before verification'); await clean(); pass('R2-02');
    other.execute('DROP TRIGGER hostile');
    // Deterministic race: other commits DDL after the first verified read, before upgrade.
    var ddlCommitted=false;
    var staleRejected=false;
    try {
      await attempt(between:(){other.execute(hostile); ddlCommitted=true;});
    } on SqliteException catch(e) {
      print('snapshot upgrade result=${e.resultCode}; extended=${e.extendedResultCode}; $e');
      check(ddlCommitted && e.extendedResultCode==517,'expected SQLITE_BUSY_SNAPSHOT (517)');
      staleRejected=true;
    }
    check(ddlCommitted,'competing DDL did not commit'); pass('R2-03');
    check(staleRejected,'stale snapshot upgraded'); pass('R2-04');
    await clean(); check(reservationCalls==before+1,'upgrade not attempted');
    // Independent write proves reservation was released; fresh read sees committed hostile schema.
    other.execute('INSERT INTO audit VALUES(9)'); other.execute('DELETE FROM audit');
    pass('R2-05');
    final a=attempts, v=verifications, r=reservationCalls;
    await schemaRejected(); check(attempts==a+1 && reservationCalls==r && verifications==v,'fresh attempt did not reject changed schema');
    other.execute('DROP TRIGGER hostile');
    await attempt(after:(){
      try { other.execute(hostile); } on SqliteException catch(e) { check(e.resultCode==5,'expected SQLITE_BUSY: $e'); return; }
      throw StateError('DDL succeeded after reservation');
    });
    pass('R2-06');
    check(attempts==a+2 && verifications==v+2 && reservationCalls==r+1,'fresh verification missing');
    await clean(); other.execute(hostile); other.execute('DROP TRIGGER hostile'); pass('R2-07');
    check(passed.length==7,'missing probes');
  } catch(e,st) { outerFailure=FailureRecord("fixture",e,st); rethrow; } finally { await finishAsync(outerFailure, () async { other.close(); await app.close(); dir.deleteSync(recursive:true); }, "fixture cleanup"); }
}
