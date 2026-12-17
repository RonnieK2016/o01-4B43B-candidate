import '../failures.dart';
import 'dart:io';
import 'package:sqlite3/sqlite3.dart';
import 'package:drift/native.dart';
import 'probe.dart' as p;
import 'security.dart' as s;

void check(bool b,String m)=>p.check(b,m);
class Refusal implements Exception { final String reason; Refusal(this.reason); }
const tables=[
 'CREATE TABLE reservation(id INTEGER PRIMARY KEY, token INTEGER NOT NULL) STRICT',
 'CREATE TABLE revision(id INTEGER PRIMARY KEY, owner INTEGER NOT NULL, expected INTEGER NOT NULL) STRICT',
 'CREATE TABLE child(id INTEGER PRIMARY KEY, revision INTEGER NOT NULL REFERENCES revision(id), value TEXT NOT NULL) STRICT',
 'CREATE TABLE deferred(id INTEGER PRIMARY KEY, revision INTEGER REFERENCES revision(id) DEFERRABLE INITIALLY DEFERRED) STRICT',
];
List<String> schema(){final out=[...tables]; for(final t in ['revision','child']) {final cols=t=='revision'?['id','owner','expected']:['id','revision','value']; for(final op in ['INSERT','DELETE']) {final row=op=='INSERT'?'NEW':'OLD'; final args=cols.map((c)=>'$row.$c').join(','); out.add("CREATE TRIGGER ${t}_${op.toLowerCase()} BEFORE $op ON $t WHEN allowed('$t','$op',$args) IS NOT 1 BEGIN SELECT RAISE(ABORT,'denied'); END");} out.add("CREATE TRIGGER ${t}_update BEFORE UPDATE ON $t BEGIN SELECT RAISE(ABORT,'denied'); END");} return out;}
class Coordinator {
 final Database db; final p.ProbeDb app; final String expected;
 Object? attempt; Object? grantToken; List<Object?>? grant;
 bool poisoned=false,sealed=false,quarantined=false;
 final removed=<int>{}; final planned=<int,List<Object?>>{};
 int calls=0;
 Coordinator(this.db,this.app,this.expected){db.createFunction(functionName:'allowed',argumentCount:const AllowedArgumentCount(5),deterministic:false,directOnly:false,function:(args){calls++; final g=grant; return g!=null && attempt!=null && identical(attempt,grantToken) && !poisoned && !sealed && List.generate(5,(i)=>p.equal(g[i],args[i])).every((v)=>v)?1:0;});}
 Never refuse(String why){poisoned=true; throw Refusal(why);}
 Future<int> scalar(String sql) async => (await app.customSelect(sql).getSingle()).read<int>('n');
 Future<void> verify() async {await app.customSelect('SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name').get();s.verify(db,expected);}
 Future<void> run(Future<void> Function(Object) body,{void Function()? between}) async {
  if(attempt!=null || quarantined) throw Refusal('unavailable');
  final token=Object(); attempt=token; poisoned=false; sealed=false; removed.clear(); planned.clear();
  { FailureRecord? boundaryFailure; try {await app.transaction(() async {await verify(); between?.call(); await app.customStatement('UPDATE main.reservation SET token=token WHERE id=1'); if(await scalar('SELECT changes() AS n')!=1) refuse('reservation'); await verify(); await body(token); if(poisoned) refuse('poisoned'); if(!sealed) refuse('unsealed');});} catch(e,st){boundaryFailure=FailureRecord("coordinator:31",e,st);rethrow;} finally {finishSync(boundaryFailure,(){grant=null;grantToken=null;attempt=null; if(db.select('PRAGMA trusted_schema').single.values.single!=0) {quarantined=true;}},"coordinator:31 cleanup");} }
 }
 Future<void> mutate(Object token,String table,String op,List<Object?> row,{List<Object?>? wrong,int count=1}) async {
  if(!identical(token,attempt)||poisoned||sealed) refuse('state');
  if(table=='revision'&&op=='INSERT'&&removed.contains(row[0])) refuse('reuse');
  final sql=op=='INSERT'?'INSERT INTO $table VALUES(?,?,?)':'DELETE FROM $table WHERE id=?';
  try {db.execute('PRAGMA trusted_schema=ON'); grantToken=token;grant=[table,op,...(wrong??row)];
   int affected;
   { FailureRecord? boundaryFailure; try {await app.customStatement(sql,op=='INSERT'?row:[row[0]]); affected=db.updatedRows;} catch(e,st){boundaryFailure=FailureRecord("coordinator:40",e,st);rethrow;} finally {finishSync(boundaryFailure,(){grant=null;grantToken=null;db.execute('PRAGMA trusted_schema=OFF');},"coordinator:40 cleanup");} }
   if(affected!=count) refuse('count');
   check(grant==null,'grant leaked');
   if(table=='revision'){if(op=='DELETE'){removed.add(row[0] as int);planned.remove(row[0]);}else{planned[row[0] as int]=List.of(row);}}
  } catch(_){poisoned=true;rethrow;}
 }
 Future<void> seal() async {if(poisoned||sealed) refuse('state'); for(final entry in planned.entries){final id=entry.key; final rows=await app.customSelect('SELECT id,owner,expected FROM revision WHERE id=$id').get(); if(rows.length!=1 || rows.single.read<int>('owner')!=entry.value[1] || rows.single.read<int>('expected')!=entry.value[2] || await scalar('SELECT count(*) AS n FROM child WHERE revision=$id')!=entry.value[2]) refuse('incomplete');} sealed=true;}
}
Future<void> run(Directory workspace) async {
 final dir=workspace.createTempSync('o01_coord_');final path='${dir.path}/test.sqlite';final db=sqlite3.open(path);final ref=sqlite3.openInMemory();
 for(final sql in schema()){db.execute(sql);ref.execute(sql);}final expected=s.snapshot(ref);ref.close();s.configure(db);db.execute('INSERT INTO reservation VALUES(1,0)');
 final other=sqlite3.open(path);other.execute('PRAGMA busy_timeout=0');db.execute('PRAGMA busy_timeout=0');final app=p.ProbeDb(NativeDatabase.opened(db));final c=Coordinator(db,app,expected);
 void pass(String id)=>print('PASS $id');
 Future<void> reject(Future<void> Function() f,String reason) async {try{await f();}on Refusal catch(e){check(e.reason==reason,'wrong refusal ${e.reason}');return;}throw StateError('expected $reason');}
 Future<void> sqlReject(Future<void> Function() f,int code) async {try{await f();}on SqliteException catch(e){print('sqlite result=${e.resultCode} extended=${e.extendedResultCode}');check(e.extendedResultCode==code,'wrong SQLite error $e');return;}throw StateError('expected SQLite error $code');}
 Future<void> build(Object t,int id) async {await c.mutate(t,'revision','INSERT',[id,7,1]);await c.mutate(t,'child','INSERT',[id,id,'value']);}
  FailureRecord? outerFailure;
 try {
 await app.customSelect('SELECT 1').get();print('Dart ${Platform.version} OS ${Platform.operatingSystemVersion}');for(final q in ['SELECT sqlite_version(),sqlite_source_id()','PRAGMA compile_options','PRAGMA journal_mode','PRAGMA foreign_keys','PRAGMA recursive_triggers','PRAGMA synchronous','PRAGMA trusted_schema']){print('$q: ${db.select(q)}');}
 await c.run((t) async {await build(t,1);await c.seal();});check(await c.scalar('SELECT count(*) AS n FROM child')==1,'child missing');pass('C2-01');pass('C2-11');
 await reject(()=>c.run((t) async {await c.mutate(t,'revision','INSERT',[2,7,1]);await c.seal();}),'incomplete');check(await c.scalar('SELECT count(*) AS n FROM revision')==1,'incomplete committed');pass('C2-02');
 await reject(()=>c.run((t) async {await c.mutate(t,'revision','INSERT',[2,7,1]);await sqlReject(()=>c.mutate(t,'child','INSERT',[2,2,'value'],wrong:[2,2,'wrong']),1811);check(c.poisoned&&c.grant==null,'not poisoned');pass('C2-03');}),'poisoned');check(await c.scalar('SELECT count(*) AS n FROM revision')==1,'caught failure committed');pass('C2-04');
 await reject(()=>c.run((t) async {await c.mutate(t,'revision','INSERT',[2,7,1],count:2); }),'count');pass('C2-05');
 await reject(()=>c.run((t) async {await build(t,2);await c.seal();await c.mutate(t,'child','INSERT',[3,2,'late']);}),'state');pass('C2-06');
 await sqlReject(()=>c.run((t) async {await build(t,2);await app.customStatement('INSERT INTO deferred VALUES(1,999)');await c.seal();}),787);check(await c.scalar('SELECT count(*) AS n FROM deferred')==0,'deferred leaked');check(await c.scalar('SELECT count(*) AS n FROM revision')==1,'commit failure leaked');other.execute('UPDATE reservation SET token=token');pass('C2-07');
 await c.run((t) async {db.execute('PRAGMA trusted_schema=ON');{ FailureRecord? boundaryFailure; try{await sqlReject(()=>app.customStatement("INSERT INTO revision VALUES(9,7,0)"),1811);} catch(e,st){boundaryFailure=FailureRecord("coordinator:65",e,st);rethrow;} finally {finishSync(boundaryFailure,(){db.execute('PRAGMA trusted_schema=OFF');},"coordinator:65 cleanup");} }await c.seal();});pass('C2-08');
 await reject(()=>c.run((t) async {await c.mutate(t,'child','DELETE',[1,1,'value']);await c.mutate(t,'revision','DELETE',[1,7,1]);await c.mutate(t,'revision','INSERT',[1,7,0]);}),'reuse');pass('C2-09');
 await reject(()=>c.run((t) async {await c.mutate(Object(),'revision','INSERT',[2,7,0]);}),'state');pass('C2-10');
 final before=c.calls;await sqlReject(()=>c.run((t) async {throw StateError('body reached');},between:(){other.execute('UPDATE reservation SET token=token+1');}),517);check(c.calls==before,'callback on stale attempt');pass('C2-12');
 other.execute('DELETE FROM reservation');await reject(()=>c.run((t) async {throw StateError('body reached');}),'reservation');check(c.calls==before,'callback on missing row');other.execute('INSERT INTO reservation VALUES(1,0)');pass('C2-13');
 check(c.attempt==null&&c.grant==null&&!c.quarantined,'cleanup');check(await c.scalar('SELECT count(*) AS n FROM revision')==1,'final revision count');check(await c.scalar('SELECT count(*) AS n FROM child')==1,'final child count');check(db.select('PRAGMA trusted_schema').single.values.single==0,'trust');await c.run((t) async {await build(t,3);await c.seal();});
 } catch(e,st) { outerFailure=FailureRecord("fixture",e,st); rethrow; } finally { await finishAsync(outerFailure, () async {other.close();await app.close();dir.deleteSync(recursive:true);}, "fixture cleanup"); }
}
