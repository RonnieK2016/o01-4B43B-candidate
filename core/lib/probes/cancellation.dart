import '../failures.dart';
import 'dart:async';
import 'dart:io';
import 'package:sqlite3/sqlite3.dart';
import 'package:drift/native.dart';
import 'probe.dart' as p;
import 'security.dart' as s;
import 'coordinator.dart' as c;
import 'transaction.dart' show Dispatcher;

class Refusal implements Exception { final String reason; Refusal(this.reason); }
class Combined implements Exception { final Object primary, cleanup; final StackTrace primaryStack, cleanupStack; Combined(this.primary,this.primaryStack,this.cleanup,this.cleanupStack); }
class Cancel { bool requested=false; void request()=>requested=true; void check(){if(requested) throw Refusal('cancelled');} }
class Gate { final entered=Completer<void>(), release=Completer<void>(); Future<void> pause() async {entered.complete();await release.future;} }
enum Point { before, between, inFlight, committed }
class Command { final int operation, id; final String value; const Command(this.operation,this.id,this.value); }
final schema=[...c.schema(),'CREATE TABLE receipt(operation INTEGER PRIMARY KEY, revision INTEGER NOT NULL UNIQUE REFERENCES revision(id), value TEXT NOT NULL) STRICT',"CREATE TRIGGER receipt_update BEFORE UPDATE ON receipt BEGIN SELECT RAISE(ABORT,'denied'); END","CREATE TRIGGER receipt_delete BEFORE DELETE ON receipt BEGIN SELECT RAISE(ABORT,'denied'); END"];
class Writer {
 final Database db; final p.ProbeDb app; final String expected;
 final Dispatcher _queue=Dispatcher(); List<Object?>? _grant; Object? _attempt;
 bool _busy=false,_quarantined=false; int entries=0, grants=0;
 Writer(this.db,this.app,this.expected){db.createFunction(functionName:'allowed',argumentCount:const AllowedArgumentCount(5),deterministic:false,directOnly:false,function:(args){final g=_grant;return _attempt!=null&&_busy&&g!=null&&List.generate(5,(i)=>p.equal(g[i],args[i])).every((v)=>v)?1:0;});}
 void clean(){p.check(db.autocommit&&_grant==null&&_attempt==null&&!_busy,'not clean');s.verify(db,expected);}
 Future<void> verify() async {await app.customSelect('SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name').get();s.verify(db,expected);}
 Future<void> mutate(String table,List<Object?> row,{Gate? gate}) async {
  p.check(!_busy&&_attempt!=null,'mutation state');_busy=true;
  Object? error; StackTrace? stack;
  try {db.execute('PRAGMA trusted_schema=ON');_grant=[table,'INSERT',...row];grants++;
   // Barrier models outstanding executor work, not a running native call.
   if(gate!=null) await gate.pause();
   await app.customStatement('INSERT INTO $table VALUES(?,?,?)',row);p.check(db.updatedRows==1,'affected');
  }catch(e,st){error=e;stack=st;}
  _grant=null;
  try{db.execute('PRAGMA trusted_schema=OFF');}catch(e,st){_quarantined=true;if(error!=null)throw Combined(error,stack!,e,st);rethrow;}finally{_busy=false;}
  if(error!=null)Error.throwWithStackTrace(error,stack!);
 }
 Future<String> submit(Command cmd,Cancel cancel,{Point? point,Gate? gate,bool lost=false,bool reconcileOnly=false}) async {
  String? result;
  await _queue.submit(() async {
   if(_quarantined)throw Refusal('unavailable');cancel.check();
   Object? error;StackTrace? stack;
   try{clean();_attempt=Object();entries++;
    await app.transaction(() async {
     await verify();await app.customStatement('UPDATE reservation SET token=token WHERE id=1');p.check(db.updatedRows==1,'reservation');await verify();cancel.check();
     final receipt=db.select('SELECT revision,value FROM receipt WHERE operation=?',[cmd.operation]);
     if(receipt.isNotEmpty){if(receipt.single['revision']!=cmd.id||receipt.single['value']!=cmd.value)throw Refusal('changed request');result='recorded';return;}
     if(reconcileOnly)throw Refusal('unknown outcome');
     if(point==Point.before)await gate!.pause();cancel.check();
     await mutate('revision',[cmd.id,7,1],gate:point==Point.inFlight?gate:null);cancel.check();
     if(point==Point.between)await gate!.pause();cancel.check();
     await mutate('child',[cmd.id,cmd.id,cmd.value]);cancel.check();
     final rows=db.select('SELECT r.owner,r.expected,c.id,c.value FROM revision r JOIN child c ON c.revision=r.id WHERE r.id=?',[cmd.id]);
     p.check(rows.length==1&&rows.single['owner']==7&&rows.single['expected']==1&&rows.single['id']==cmd.id&&rows.single['value']==cmd.value,'graph mismatch');
     await app.customStatement('INSERT INTO receipt VALUES(?,?,?)',[cmd.operation,cmd.id,cmd.value]);p.check(db.updatedRows==1,'receipt affected');cancel.check();result='committed';
    });
    if(point==Point.committed)await gate!.pause();
    if(lost){_quarantined=true;throw Refusal('acknowledgment lost');}
   }catch(e,st){error=e;stack=st;}
   _attempt=null;
   try{clean();}catch(e,st){_quarantined=true;if(error!=null)throw Combined(error,stack!,e,st);rethrow;}
   if(error!=null)Error.throwWithStackTrace(error,stack!);
  });return result!;
 }
 Future<void> close()=>app.close();
}
Future<void> run(Directory workspace) async {
 final dir=workspace.createTempSync('o01_cu_');final path='${dir.path}/test.sqlite';final ref=sqlite3.openInMemory(), initial=sqlite3.open(path);
 for(final sql in schema){ref.execute(sql);initial.execute(sql);}final expected=s.snapshot(ref);ref.close();s.configure(initial);initial.execute('INSERT INTO reservation VALUES(1,0)');initial.close();
 Future<Writer> open() async {final db=sqlite3.open(path);s.configure(db);final app=p.ProbeDb(NativeDatabase.opened(db));final w=Writer(db,app,expected);await app.customSelect('SELECT 1').get();w.clean();return w;}
 var w=await open();final observer=sqlite3.open(path);observer.execute('PRAGMA busy_timeout=0');
 Future<void> reject(Future<String> f,String reason) async {try{await f;}on Refusal catch(e){p.check(e.reason==reason,'wrong refusal ${e.reason}');return;}throw StateError('expected $reason');}
 void absent(int id){for(final t in ['revision','child','receipt']){final col=t=='receipt'?'operation':'id';p.check(observer.select('SELECT * FROM $t WHERE $col=?',[id]).isEmpty,'persisted $t');}}
 void present(int id,String value){p.check(observer.select('SELECT * FROM receipt WHERE operation=? AND revision=? AND value=?',[id,id,value]).length==1,'receipt missing');p.check(observer.select('SELECT * FROM child WHERE id=? AND revision=? AND value=?',[id,id,value]).length==1,'child missing');p.check(observer.select('SELECT * FROM revision WHERE id=?',[id]).length==1,'revision missing');}
 void idle(){w.clean();observer.execute('UPDATE reservation SET token=token WHERE id=1');}
  FailureRecord? outerFailure;
 try{
 print('Dart ${Platform.version} OS ${Platform.operatingSystemVersion}');for(final q in ['SELECT sqlite_version(),sqlite_source_id()','PRAGMA compile_options','PRAGMA journal_mode','PRAGMA foreign_keys','PRAGMA recursive_triggers','PRAGMA synchronous','PRAGMA trusted_schema']){print('$q: ${w.db.select(q)}');}
 final hold=Gate();final first=w.submit(const Command(100,100,'hold'),Cancel(),point:Point.before,gate:hold);await hold.entered.future;final entries=w.entries;final queued=Cancel();final q=reject(w.submit(const Command(1,1,'q'),queued),'cancelled');queued.request();hold.release.complete();await first;await q;p.check(w.entries==entries,'queued entered');absent(1);idle();print('PASS CU-01');
 for(final point in [Point.before,Point.between,Point.inFlight]){
  final id=point==Point.before?2:point==Point.between?3:4;final gate=Gate(), cancel=Cancel();final before=w.grants;final failed=reject(w.submit(Command(id,id,'cancel'),cancel,point:point,gate:gate),'cancelled');await gate.entered.future;cancel.request();
  Future<String>? next;
  if(point==Point.inFlight){final n=w.entries;next=w.submit(const Command(101,101,'next'),Cancel());await Future<void>.delayed(Duration.zero);p.check(w.entries==n&&w._busy&&w._grant!=null&&!w.db.autocommit,'lease released');try{observer.execute('UPDATE reservation SET token=token');throw StateError('writer not reserved');}on SqliteException catch(e){p.check(e.resultCode==5,'wrong busy');}}
  gate.release.complete();await failed;if(next!=null)await next;absent(id);idle();p.check(w.grants==before+(point==Point.before?0:point==Point.between?1:3),'grant count');print('PASS CU-0$id');
 }
 final post=Gate(), late=Cancel();final committed=w.submit(const Command(5,5,'late'),late,point:Point.committed,gate:post);await post.entered.future;late.request();present(5,'late');post.release.complete();p.check(await committed=='committed','late cancellation');idle();print('PASS CU-05');
 await reject(w.submit(const Command(6,6,'lost'),Cancel(),lost:true),'acknowledgment lost');present(6,'lost');p.check(w._quarantined,'not quarantined');await w.close();w=await open();final grants=w.grants;p.check(await w.submit(const Command(6,6,'lost'),Cancel(),reconcileOnly:true)=='recorded','reconcile');p.check(w.grants==grants,'reconcile grant');print('PASS CU-06');
 p.check(await w.submit(const Command(6,6,'lost'),Cancel())=='recorded','retry');await reject(w.submit(const Command(6,6,'changed'),Cancel()),'changed request');p.check(w.grants==grants,'retry grant');present(6,'lost');idle();print('PASS CU-07');
 await reject(w.submit(const Command(8,8,'unknown'),Cancel(),reconcileOnly:true),'unknown outcome');p.check(w.grants==grants,'unknown grant');absent(8);idle();print('PASS CU-08');
 } catch(e,st) { outerFailure=FailureRecord("fixture",e,st); rethrow; } finally { await finishAsync(outerFailure, () async {observer.close();await w.close();dir.deleteSync(recursive:true);}, "fixture cleanup"); }
}
