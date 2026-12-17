import '../failures.dart';
import 'dart:async';
import 'dart:io';
import 'package:sqlite3/sqlite3.dart';
import 'package:drift/native.dart';
import 'probe.dart' as p;
import 'security.dart' as s;
import 'coordinator.dart' as old;
import 'transaction.dart' show Dispatcher;

class Refusal implements Exception { final String reason; Refusal(this.reason); }
class Command {
 final int id; final List<String> values;
 Command(this.id, Iterable<String> values): values=List.unmodifiable(values);
}
// Test-only faults, never part of the public command interface.
enum Fault { none, incomplete, sql, validation, overlap, reentrant, stale, late, wrongValue }
class Boundary {
 final Database _db; final p.ProbeDb _app; final String _expected;
 final Dispatcher _queue=Dispatcher();
 Object? _attempt, _previous, _grantToken;
 List<Object?>? _grant;
 bool _poisoned=false, _sealed=false, _busy=false, _quarantined=false;
 Boundary(this._db,this._app,this._expected) {
  _db.createFunction(functionName:'allowed',argumentCount:const AllowedArgumentCount(5),deterministic:false,directOnly:false,function:(args){final g=_grant;return g!=null && _attempt!=null && identical(_attempt,_grantToken) && !_poisoned && !_sealed && _busy && List.generate(5,(i)=>p.equal(g[i],args[i])).every((v)=>v)?1:0;});
 }
 Never _deny(String reason){_poisoned=true;throw Refusal(reason);}
 Future<void> submit(Command command)=>_queue.submit(()=>_run(command,Fault.none));
 Future<void> _test(Command command,Fault fault)=>_queue.submit(()=>_run(command,fault));
 Future<void> _verify() async {await _app.customSelect('SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name').get();s.verify(_db,_expected);}
 Future<void> _mutate(Object token,List<Object?> row,{bool wrong=false,Future<void> Function()? hook}) async {
  if(!identical(token,_attempt)||_sealed||_poisoned||_busy) _deny('state');
  _busy=true;
  try {
   if(hook!=null) await hook();
   if(_poisoned) _deny('poisoned');
   final table=row[0] as String;
   final sql=table=='revision'?'INSERT INTO revision VALUES(?,?,?)':'INSERT INTO child VALUES(?,?,?)';
   final args=row.sublist(2);
   if(wrong) args[2]='wrong';
   _db.execute('PRAGMA trusted_schema=ON');_grantToken=token;_grant=row;
   int count;
   { FailureRecord? boundaryFailure; try {await _app.customStatement(sql,args);count=_db.updatedRows;} catch(e,st){boundaryFailure=FailureRecord("boundary:44",e,st);rethrow;} finally {finishSync(boundaryFailure,(){_grant=null;_grantToken=null;_db.execute('PRAGMA trusted_schema=OFF');},"boundary:44 cleanup");} }
   if(count!=1) _deny('count');
  } catch(_){_poisoned=true;rethrow;} finally {_busy=false;}
 }
 Future<List<List<Object?>>> _graph() async {
  final headers=await _app.customSelect('SELECT id,owner,expected FROM revision ORDER BY id').get();
  final children=await _app.customSelect('SELECT id,revision,value FROM child ORDER BY id').get();
  return [for(final r in headers) ['revision','INSERT',r.read<int>('id'),r.read<int>('owner'),r.read<int>('expected')],for(final r in children) ['child','INSERT',r.read<int>('id'),r.read<int>('revision'),r.read<String>('value')]];
 }
 bool _same(List<List<Object?>> a,List<List<Object?>> b)=>a.length==b.length && List.generate(a.length,(i)=>List.generate(5,(j)=>p.equal(a[i][j],b[i][j])).every((v)=>v)).every((v)=>v);
 Future<void> _run(Command cmd,Fault fault) async {
  if(_quarantined||_attempt!=null) throw Refusal('unavailable');
  final token=Object();_attempt=token;_poisoned=false;_sealed=false;
  { FailureRecord? boundaryFailure; try {await _app.transaction(() async {
   await _verify();await _app.customStatement('UPDATE main.reservation SET token=token WHERE id=1');if(_db.updatedRows!=1) _deny('reservation');await _verify();
   final before=await _graph();
   if(cmd.id<=0||cmd.id>1000000||cmd.values.isEmpty||cmd.values.length>99) _deny('plan');
   if(before.any((r)=>r[0]=='revision'&&r[2]==cmd.id)) _deny('existing');
   final plan=List<List<Object?>>.unmodifiable([List<Object?>.unmodifiable(['revision','INSERT',cmd.id,7,cmd.values.length]),for(var i=0;i<cmd.values.length;i++) List<Object?>.unmodifiable(['child','INSERT',cmd.id*100+i,cmd.id,cmd.values[i]])]);
   final expected=[...before,...plan]..sort((a,b){final t=(b[0] as String).compareTo(a[0] as String);return t!=0?t:(a[2] as int).compareTo(b[2] as int);});
   Future<void> caught(Future<void> Function() f) async {try{await f();}on Refusal {return;}on SqliteException {return;}throw StateError('fault unexpectedly succeeded');}
   if(fault==Fault.stale){await caught(()=>_mutate(_previous!,plan.first));}
   else if(fault==Fault.overlap){final entered=Completer<void>();final release=Completer<void>();final first=_mutate(token,plan.first,hook:() async {entered.complete();await release.future;});await entered.future;try{await caught(()=>_mutate(token,plan.first));}finally{release.complete();await caught(()=>first);}}
   else if(fault==Fault.reentrant){await caught(()=>_mutate(token,plan.first,hook:()=>_mutate(token,plan.first)));}
   else {for(final row in plan.take(fault==Fault.incomplete?1:plan.length)){if(fault==Fault.sql && row[0]=='child'){await caught(()=>_mutate(token,row,wrong:true));break;}await _mutate(token,row);}}
   if(_poisoned) _deny('poisoned');
   try {if(fault==Fault.validation) throw Refusal('validation');if(!_same(await _graph(),expected)) _deny('graph');if(fault==Fault.wrongValue){final altered=expected.map((r)=>List<Object?>.of(r)).toList();altered.last[4]='different';if(!_same(await _graph(),altered)) _deny('graph');}_sealed=true;}catch(_){_poisoned=true;if(fault!=Fault.validation) rethrow;}
   if(fault==Fault.late) await caught(()=>_mutate(token,plan.first));
   if(_poisoned||!_sealed||_busy||_grant!=null) _deny('commit gate');
  });} catch(e,st){boundaryFailure=FailureRecord("boundary:73",e,st);rethrow;} finally {finishSync(boundaryFailure,(){_previous=token;_attempt=null;_grant=null;_grantToken=null;if(_busy||_db.select('PRAGMA trusted_schema').single.values.single!=0)_quarantined=true;},"boundary:73 cleanup");} }
 }
}
Future<void> run(Directory workspace) async {
 final dir=workspace.createTempSync('o01_boundary_');final db=sqlite3.open('${dir.path}/test.sqlite');final ref=sqlite3.openInMemory();
 for(final sql in old.schema()){db.execute(sql);ref.execute(sql);}final expected=s.snapshot(ref);ref.close();s.configure(db);db.execute('INSERT INTO reservation VALUES(1,0)');final app=p.ProbeDb(NativeDatabase.opened(db));final b=Boundary(db,app,expected);
 Future<void> reject(Command c,Fault f,String reason) async {final before=await b._graph();try{await b._test(c,f);}on Refusal catch(e){p.check(e.reason==reason,'wrong refusal ${e.reason}');p.check(b._same(before,await b._graph()),'rollback mismatch');p.check(b._attempt==null&&b._grant==null&&!b._busy&&!b._quarantined,'cleanup');return;}throw StateError('expected refusal');}
  FailureRecord? outerFailure;
 try {await app.customSelect('SELECT 1').get();print('Dart ${Platform.version} OS ${Platform.operatingSystemVersion}');for(final q in ['SELECT sqlite_version(),sqlite_source_id()','PRAGMA compile_options','PRAGMA journal_mode','PRAGMA foreign_keys','PRAGMA recursive_triggers','PRAGMA synchronous','PRAGMA trusted_schema']){print('$q: ${db.select(q)}');}
 final values=['a','b'];final command=Command(1,values);values[0]='changed';await b.submit(command);p.check((await b._graph()).any((r)=>r[4]=='a'),'plan copy');await reject(Command(2,['x']),Fault.wrongValue,'graph');print('PASS CB2-01');
 await reject(Command(1,['extra']),Fault.none,'existing');print('PASS CB2-02');
 await reject(Command(2,[]),Fault.none,'plan');await reject(Command(2,['x']),Fault.incomplete,'graph');print('PASS CB2-03');
 await reject(Command(2,['x']),Fault.sql,'poisoned');await reject(Command(2,['x']),Fault.validation,'commit gate');print('PASS CB2-04');
 await reject(Command(2,['x']),Fault.overlap,'poisoned');await reject(Command(2,['x']),Fault.reentrant,'poisoned');print('PASS CB2-05');
 await reject(Command(2,['x']),Fault.stale,'poisoned');print('PASS CB2-06');
 await reject(Command(2,['x']),Fault.late,'commit gate');print('PASS CB2-07');
 await Future.wait([b.submit(Command(2,['x'])),b.submit(Command(3,['y']))]);p.check((await b._graph()).length==7,'final graph');print('PASS CB2-08');
 } catch(e,st) { outerFailure=FailureRecord("fixture",e,st); rethrow; } finally { await finishAsync(outerFailure, () async {await app.close();dir.deleteSync(recursive:true);}, "fixture cleanup"); }
}
