import '../failures.dart';
import 'dart:io';
import 'package:sqlite3/sqlite3.dart';
import 'package:drift/native.dart';
import 'probe.dart' as p;
import 'security.dart' as s;
import 'coordinator.dart' as c;
import 'transaction.dart' show Dispatcher;

enum Fault { none, statement, deferred, cleanup, unknown }
class Refusal implements Exception { final String reason; Refusal(this.reason); }
class Failure implements Exception {
 final Object primary; final StackTrace primaryStack; final Object cleanup;
 Failure(this.primary,this.primaryStack,this.cleanup);
}
class Writer {
 final Database _db; final p.ProbeDb _app; final String _expected;
 final Dispatcher _queue=Dispatcher();
 bool quarantined=false, retired=false;
 List<Object?>? _grant;
 Object? _attempt;
 int entries=0;
 Writer(this._db,this._app,this._expected) {
  _db.createFunction(functionName:'allowed',argumentCount:const AllowedArgumentCount(5),deterministic:false,directOnly:false,function:(args){final g=_grant;return _attempt!=null && g!=null && List.generate(5,(i)=>p.equal(g[i],args[i])).every((v)=>v)?1:0;});
 }
 void clean(){p.check(_db.autocommit,'native transaction active');p.check(_grant==null&&_attempt==null,'authorization active');s.verify(_db,_expected);}
 Future<void> verify() async {await _app.customSelect('SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name').get();s.verify(_db,_expected);}
 Future<void> submit(int id,{Fault fault=Fault.none})=>_queue.submit(()=>_run(id,fault));
 Future<void> _run(int id,Fault fault) async {
  if(quarantined||retired) throw Refusal('unavailable');
  Object? primary; StackTrace? stack;
  try {
   clean();_attempt=Object();entries++;
   await _app.transaction(() async {
    await verify();p.check(!_db.autocommit,'expected active native transaction');
    await _app.customStatement('UPDATE main.reservation SET token=token WHERE id=1');p.check(_db.updatedRows==1,'reservation');await verify();
    _db.execute('PRAGMA trusted_schema=ON');_grant=['revision','INSERT',id,7,0];
    { FailureRecord? boundaryFailure; try {await _app.customStatement('INSERT INTO revision VALUES(?,?,?)',[id,7,fault==Fault.statement||fault==Fault.cleanup?1:0]);p.check(_db.updatedRows==1,'affected');} catch(e,st){boundaryFailure=FailureRecord("cleanup:39",e,st);rethrow;} finally {finishSync(boundaryFailure,(){_grant=null;_db.execute('PRAGMA trusted_schema=OFF');},"cleanup:39 cleanup");} }
    if(fault==Fault.deferred) await _app.customStatement('INSERT INTO deferred VALUES(?,?)',[id,999999]);
   });
   if(fault==Fault.unknown) throw Refusal('acknowledgment lost');
  } catch(e,st){primary=e;stack=st;}
  _grant=null;_attempt=null;
  try {clean();if(fault==Fault.cleanup) throw Refusal('injected cleanup failure');}
  catch(e){quarantined=true;if(primary!=null) throw Failure(primary,stack!,e);rethrow;}
  if(fault==Fault.unknown) quarantined=true;
  if(primary!=null) Error.throwWithStackTrace(primary,stack!);
 }
 Future<void> retire() async {if(!quarantined) throw Refusal('not quarantined');await _queue.submit(() async {await _app.close();retired=true;});}
}
Future<void> run(Directory workspace) async {
 final dir=workspace.createTempSync('o01_cleanup_');final path='${dir.path}/test.sqlite';
 final ref=sqlite3.openInMemory();final initial=sqlite3.open(path);
 for(final sql in c.schema()){ref.execute(sql);initial.execute(sql);}final expected=s.snapshot(ref);ref.close();s.configure(initial);initial.execute('INSERT INTO reservation VALUES(1,0)');initial.close();
 Future<Writer> open() async {final db=sqlite3.open(path);s.configure(db);final app=p.ProbeDb(NativeDatabase.opened(db));final w=Writer(db,app,expected);await app.customSelect('SELECT 1').get();w.clean();return w;}
 var w=await open();final observer=sqlite3.open(path);observer.execute('PRAGMA busy_timeout=0');
 int count(int id)=>observer.select('SELECT count(*) AS n FROM revision WHERE id=?',[id]).single['n'] as int;
 void idle(){w.clean();observer.execute('UPDATE reservation SET token=token WHERE id=1');}
 Future<void> sqlFail(int id,Fault f,int code) async {try{await w.submit(id,fault:f);}on SqliteException catch(e){print('expected extended=${e.extendedResultCode}');p.check(e.extendedResultCode==code,'wrong SQLite error');return;}throw StateError('expected SQLite failure');}
 Future<void> unavailable(Future<void> f) async {try{await f;}on Refusal catch(e){p.check(e.reason=='unavailable','wrong refusal');return;}throw StateError('expected unavailable');}
  FailureRecord? outerFailure;
 try {
 print('Dart ${Platform.version} OS ${Platform.operatingSystemVersion}');for(final q in ['SELECT sqlite_version(),sqlite_source_id()','PRAGMA compile_options','PRAGMA journal_mode','PRAGMA foreign_keys','PRAGMA recursive_triggers','PRAGMA synchronous','PRAGMA trusted_schema']){print('$q: ${w._db.select(q)}');}
 await w.submit(1);idle();p.check(count(1)==1,'commit missing');print('PASS NQ-01');
 await sqlFail(2,Fault.statement,1811);idle();p.check(count(2)==0,'failed statement persisted');print('PASS NQ-02');
 await sqlFail(3,Fault.deferred,787);idle();p.check(count(3)==0&&observer.select('SELECT * FROM deferred').isEmpty,'failed commit persisted');print('PASS NQ-03');
 final entries=w.entries;
 final failed=w.submit(4,fault:Fault.cleanup);final queued=unavailable(w.submit(5));
 try{await failed;throw StateError('expected cleanup failure');}on Failure catch(e){final primary=e.primary;p.check(primary is SqliteException && primary.extendedResultCode==1811 && e.cleanup is Refusal && e.primaryStack.toString().isNotEmpty,'primary lost');}
 p.check(w.quarantined&&count(4)==0,'quarantine missing');print('PASS NQ-04');
 await queued;p.check(w.entries==entries+1&&count(5)==0,'queued command entered');print('PASS NQ-05');
 final old=w;await old.retire();w=await open();p.check(old.retired&&!identical(old,w),'replacement');w.clean();await w.submit(6);idle();p.check(count(6)==1,'replacement write');print('PASS NQ-06');
 try{await w.submit(7,fault:Fault.unknown);throw StateError('expected lost acknowledgment');}on Refusal catch(e){p.check(e.reason=='acknowledgment lost','wrong outcome');}
 p.check(w.quarantined&&count(7)==1,'uncertain committed outcome');final attempts=w.entries;await unavailable(w.submit(7));p.check(w.entries==attempts&&count(7)==1,'blind replay');print('PASS NQ-07');
 } catch(e,st) { outerFailure=FailureRecord("fixture",e,st); rethrow; } finally { await finishAsync(outerFailure, () async {observer.close();if(!w.retired) await w._app.close();dir.deleteSync(recursive:true);}, "fixture cleanup"); }
}
