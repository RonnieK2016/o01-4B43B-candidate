import '../failures.dart';
import 'dart:async';
import 'dart:io';
import 'package:sqlite3/sqlite3.dart';
import 'probe.dart' as p;
import 'security.dart' as s;
import 'package:drift/native.dart';

const ddl = [
  'CREATE TABLE reservation(id INTEGER PRIMARY KEY, token INTEGER NOT NULL) STRICT',
  'CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT NOT NULL) STRICT',
  "CREATE TRIGGER protect BEFORE INSERT ON items WHEN allowed(NEW.id,NEW.name) IS NOT 1 BEGIN SELECT RAISE(ABORT,'denied'); END",
  "CREATE TRIGGER no_update BEFORE UPDATE ON items BEGIN SELECT RAISE(ABORT,'denied'); END",
  "CREATE TRIGGER no_delete BEFORE DELETE ON items BEGIN SELECT RAISE(ABORT,'denied'); END",
];
void check(bool ok, String why) => p.check(ok,why);
Future<void> rejects(Future<void> Function() f, String text) async {
  try { await f(); } catch(e) { check(e.toString().toLowerCase().contains(text), 'wrong failure: $e'); return; }
  throw StateError('unexpected success: $text');
}
class Dispatcher {
  Future<void> _tail = Future.value();
  final _zoneKey = Object();
  Future<void> submit(Future<void> Function() task) {
    if (Zone.current[_zoneKey] == true) return Future.error(StateError('nested command'));
    final result = _tail.then((_) => runZoned(task, zoneValues: {_zoneKey:true}));
    _tail = result.then<void>((_) {}, onError: (Object e, StackTrace st) {});
    return result;
  }
}
Future<void> run(Directory workspace) async {
  final dir=workspace.createTempSync('o01_tx_');
  final path='${dir.path}/test.sqlite';
  final db=sqlite3.open(path);
  final ref=sqlite3.openInMemory();
  for(final sql in ddl) { ref.execute(sql); db.execute(sql); }
  final expected=s.snapshot(ref); ref.close();
  s.configure(db); db.execute('INSERT INTO reservation VALUES(1,0)');
  final other=sqlite3.open(path); other.execute('PRAGMA busy_timeout=0');
  List<Object?>? grant;
  var calls=0;
  db.createFunction(functionName:'allowed',argumentCount:const AllowedArgumentCount(2),deterministic:false,directOnly:false,function:(args){
    calls++; final g=grant; return g!=null && p.equal(g[0],args[0]) && p.equal(g[1],args[1]) ? 1:0;
  });
  final app=p.ProbeDb(NativeDatabase.opened(db));
  final dispatcher=Dispatcher();
  final passed=<String>{};
  void pass(String id) { check(passed.add(id),'duplicate probe'); print('PASS $id'); }
  Future<int> scalar(String sql,String col) async => (await app.customSelect(sql).getSingle()).read<int>(col);
  Future<void> verify() async {
    // Raw handle is used only for synchronous read-only catalog inspection in this fixture.
    s.verify(db,expected);
  }
  Future<void> reserve() async {
    await app.customStatement('UPDATE reservation SET token=token WHERE id=1');
    check(await scalar('SELECT changes() AS n','n')==1,'reservation row missing');
  }
  void busy(String sql) {
    try { other.execute(sql); } on SqliteException catch(e) { check(e.resultCode==5,'expected SQLITE_BUSY: $e'); return; }
    throw StateError('competing writer succeeded');
  }
  Future<void> protected(int id,String name,{String? expectedName}) async {
    check(grant==null,'nested grant');
    await app.customStatement('PRAGMA trusted_schema=ON');
    { FailureRecord? boundaryFailure; try {
      grant=[id,expectedName??name];
      try { await app.customStatement('INSERT INTO items VALUES(?,?)',[id,name]); }
      finally { grant=null; }
    } catch(e,st){boundaryFailure=FailureRecord("transaction:69",e,st);rethrow;} finally {await finishAsync(boundaryFailure,() async{ await app.customStatement('PRAGMA trusted_schema=OFF'); },"transaction:69 cleanup");} }
  }
  Future<void> clean() async {
    check(grant==null,'stale grant');
    check(await scalar('PRAGMA trusted_schema','trusted_schema')==0,'stale trust');
  }
  FailureRecord? outerFailure;
  try {
    await app.customSelect('SELECT 1').get();
    // Control: independent writer is functional before the Drift transaction.
    other.execute('UPDATE reservation SET token=token WHERE id=1');
    final entered=Completer<void>(); final release=Completer<void>();
    final events=<String>[];
    final first=dispatcher.submit(() async {
      events.add('first-start');
      await app.transaction(() async {
        await reserve();
        busy('UPDATE reservation SET token=token WHERE id=1'); pass('T2-02');
        await verify();
        check(await scalar('SELECT count(*) AS n FROM items','n')==0,'eligibility'); pass('T2-03');
        busy('CREATE TABLE intruder(x INTEGER)'); pass('T2-10');
        await rejects(()=>dispatcher.submit(() async {}),'nested command'); pass('T2-05');
        entered.complete(); await release.future;
        final before=calls;
        await protected(1,'correct');
        check(calls==before+1,'callback count'); pass('T2-11');
        await clean(); pass('T2-07');
        check(await scalar('SELECT count(*) AS n FROM items','n')==1 && grant==null,'postcondition'); pass('T2-08');
      });
      await clean(); pass('T2-09'); events.add('first-end');
    });
    // Propagate early failure instead of waiting forever for entered.
    await Future.any([entered.future,first]);
    final second=dispatcher.submit(() async { events.add('ordinary'); await clean(); check(await scalar('SELECT count(*) AS n FROM items','n')==1,'committed visibility'); });
    try { await Future<void>.delayed(Duration.zero); check(!events.contains('ordinary'),'interleaving'); pass('T2-04'); }
    finally { release.complete(); }
    await first; await second;
    check(events.join(',')=='first-start,first-end,ordinary','serialization'); pass('T2-01');
    other.execute('UPDATE reservation SET token=token WHERE id=1');
    await rejects(()=>dispatcher.submit(()=>app.transaction(() async {
      await reserve(); await verify(); await protected(2,'wrong',expectedName:'expected');
    })),'denied'); pass('T2-06');
    await clean(); check(await scalar('SELECT count(*) AS n FROM items','n')==1,'failed insert persisted'); pass('T2-12');
    await rejects(()=>dispatcher.submit(()=>app.transaction(() async {
      await reserve(); await verify(); await app.customStatement('PRAGMA trusted_schema=ON');
      { FailureRecord? boundaryFailure; try { await app.customStatement("INSERT INTO items VALUES(2,'wrong')"); } catch(e,st){boundaryFailure=FailureRecord("transaction:115",e,st);rethrow;} finally {await finishAsync(boundaryFailure,() async{ await app.customStatement('PRAGMA trusted_schema=OFF'); },"transaction:115 cleanup");} }
    })),'denied');
    await clean(); check(await scalar('SELECT count(*) AS n FROM items','n')==1,'unauthorized insert persisted'); pass('T2-13');
    check(passed.length==13,'missing probes');
  } catch(e,st) { outerFailure=FailureRecord("fixture",e,st); rethrow; } finally { await finishAsync(outerFailure, () async { other.close(); await app.close(); dir.deleteSync(recursive:true); }, "fixture cleanup"); }
}
