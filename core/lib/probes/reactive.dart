import '../failures.dart';
import 'dart:async';
import 'dart:io';
import 'package:drift/drift.dart';
import 'package:drift/native.dart';
import 'package:sqlite3/sqlite3.dart' as sql;
import 'probe.dart' as p;
import 'security.dart' as s;
import 'cancellation.dart' as c;

// Metadata only: custom queries return QueryRow, never mapped table rows.
class WatchTable extends Table with TableInfo<WatchTable, Never> {
  @override final GeneratedDatabase attachedDatabase;
  @override final String actualTableName;
  final String? alias;
  WatchTable(this.attachedDatabase,this.actualTableName,[this.alias]);
  @override String get aliasedName=>alias??actualTableName;
  @override List<GeneratedColumn> get $columns=>const [];
  @override Set<GeneratedColumn> get $primaryKey=>const {};
  @override Never map(Map<String,dynamic> data,{String? tablePrefix})=>throw UnsupportedError('metadata only');
  @override WatchTable createAlias(String alias)=>WatchTable(attachedDatabase,actualTableName,alias);
}
class ReactiveDb extends p.ProbeDb {
  ReactiveDb(QueryExecutor e):super(e);
  late final revision=WatchTable(this,'revision'), child=WatchTable(this,'child'), receipt=WatchTable(this,'receipt'), reservation=WatchTable(this,'reservation');
  @override Iterable<TableInfo> get allTables=>[revision,child,receipt,reservation];
  @override List<DatabaseSchemaEntity> get allSchemaEntities=>allTables.toList();
}
const graphSql='SELECT (SELECT count(*) FROM revision) AS r,(SELECT count(*) FROM child) AS c,(SELECT count(*) FROM receipt) AS o';
String graph(QueryRow row)=>'${row.read<int>('r')}/${row.read<int>('c')}/${row.read<int>('o')}';
class Recorder {
  final values=<String>[]; final errors=<Object>[];
  late final StreamSubscription<String> sub;
  Recorder(Stream<String> stream){sub=stream.listen((v){values.add(v);print('emission $v');},onError:(Object e){errors.add(e);print('stream error $e');});}
  Future<void> waitFor(String value) async {final end=DateTime.now().add(const Duration(seconds:5));while(!values.contains(value)&&DateTime.now().isBefore(end)){await Future<void>.delayed(const Duration(milliseconds:10));}p.check(values.contains(value)&&errors.isEmpty,'missing emission $value: $values $errors');}
  Future<void> quiet() async {await Future<void>.delayed(const Duration(milliseconds:150));p.check(errors.isEmpty,'stream errors');}
  void only(Set<String> allowed){p.check(errors.isEmpty&&values.every(allowed.contains),'unexpected emissions $values');}
  Future<void> close()=>sub.cancel();
}
class Writer {
  final sql.Database db; final ReactiveDb app; final String expected;
  List<Object?>? grant;
  Writer(this.db,this.app,this.expected){db.createFunction(functionName:'allowed',argumentCount:const sql.AllowedArgumentCount(5),deterministic:false,directOnly:false,function:(args){final g=grant;return g!=null&&List.generate(5,(i)=>p.equal(g[i],args[i])).every((v)=>v)?1:0;});}
  void clean(){p.check(db.autocommit&&grant==null,'not clean');s.verify(db,expected);}
  Stream<String> watch()=>app.customSelect(graphSql,readsFrom:{app.revision,app.child,app.receipt}).watchSingle().map(graph);
  Future<void> insert(WatchTable table,List<Object?> row) async {
    db.execute('PRAGMA trusted_schema=ON');grant=[table.actualTableName,'INSERT',...row];
    { FailureRecord? boundaryFailure; try {await app.customInsert('INSERT INTO ${table.actualTableName} VALUES(?,?,?)',variables:row.map((v)=>v is int?Variable<int>(v):Variable<String>(v as String)).toList(),updates:{table});p.check(db.updatedRows==1,'affected');} catch(e,st){boundaryFailure=FailureRecord("reactive:49",e,st);rethrow;} finally {finishSync(boundaryFailure,(){grant=null;db.execute('PRAGMA trusted_schema=OFF');},"reactive:49 cleanup");} }
  }
  Future<void> build(int id,{c.Gate? gate,c.Cancel? cancel,bool deferred=false}) async {
    { FailureRecord? boundaryFailure; try{await app.transaction(() async {
      await app.customSelect('SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name').get();s.verify(db,expected);
      await app.customStatement('UPDATE reservation SET token=token WHERE id=1');p.check(db.updatedRows==1,'reservation');s.verify(db,expected);
      final old=db.select('SELECT revision,value FROM receipt WHERE operation=?',[id]);if(old.isNotEmpty){p.check(old.single['revision']==id&&old.single['value']=='value','changed');return;}
      await insert(app.revision,[id,7,1]);if(gate!=null)await gate.pause();cancel?.check();
      await insert(app.child,[id,id,'value']);
      await app.customInsert('INSERT INTO receipt VALUES(?,?,?)',variables:[Variable<int>(id),Variable<int>(id),Variable<String>('value')],updates:{app.receipt});
      p.check(db.select('SELECT * FROM child WHERE revision=? AND value=?',[id,'value']).length==1,'graph');
      if(deferred)await app.customStatement('INSERT INTO deferred VALUES(1,999)');
    });} catch(e,st){boundaryFailure=FailureRecord("reactive:61",e,st);rethrow;} finally {finishSync(boundaryFailure,(){clean();},"reactive:61 cleanup");} }
  }
}
Future<void> run(Directory workspace) async {
 final dir=workspace.createTempSync('o01_rc_');final path='${dir.path}/test.sqlite';final ref=sql.sqlite3.openInMemory(), initial=sql.sqlite3.open(path);
 for(final ddl in c.schema){ref.execute(ddl);initial.execute(ddl);}final expected=s.snapshot(ref);ref.close();s.configure(initial);initial.execute('INSERT INTO reservation VALUES(1,0)');initial.close();
 Future<Writer> open() async {final db=sql.sqlite3.open(path);s.configure(db);final app=ReactiveDb(NativeDatabase.opened(db));final w=Writer(db,app,expected);await app.customSelect('SELECT 1').get();w.clean();return w;}
 var w=await open();final observer=sql.sqlite3.open(path);Recorder? rec, raw;
 String persisted(){final r=observer.select(graphSql).single;return '${r['r']}/${r['c']}/${r['o']}';}
  FailureRecord? outerFailure;
 try{
 for(final q in ['SELECT sqlite_version(),sqlite_source_id()','PRAGMA compile_options','PRAGMA journal_mode','PRAGMA foreign_keys','PRAGMA recursive_triggers','PRAGMA synchronous','PRAGMA trusted_schema']){print('$q: ${w.db.select(q)}');}
 rec=Recorder(w.watch());await rec.waitFor('0/0/0');rec.only({'0/0/0'});print('PASS RC-01');
 final gate=c.Gate();final f=w.build(1,gate:gate);await gate.entered.future.timeout(const Duration(seconds:5));
 try{await rec.quiet();rec.only({'0/0/0'});p.check(persisted()=='0/0/0','partial persisted');}finally{gate.release.complete();}
 await f;await rec.waitFor('1/1/1');rec.only({'0/0/0','1/1/1'});p.check(persisted()=='1/1/1','commit');print('PASS RC-02');print('PASS RC-03');
 final cancel=c.Cancel(), rollback=c.Gate();final failed=w.build(2,gate:rollback,cancel:cancel).then<void>((_)=>throw StateError('expected cancellation'),onError:(Object e){p.check(e is c.Refusal&&e.reason=='cancelled','wrong cancellation $e');});await rollback.entered.future.timeout(const Duration(seconds:5));cancel.request();rollback.release.complete();await failed;await rec.quiet();rec.only({'0/0/0','1/1/1'});p.check(persisted()=='1/1/1','rollback');print('PASS RC-04');
 try{await w.build(3,deferred:true);throw StateError('expected FK failure');}on sql.SqliteException catch(e){p.check(e.extendedResultCode==787,'wrong FK $e');}await rec.quiet();rec.only({'0/0/0','1/1/1'});p.check(persisted()=='1/1/1','failed commit');print('PASS RC-05');
 await w.build(1);await rec.quiet();rec.only({'0/0/0','1/1/1'});p.check(persisted()=='1/1/1','retry');print('PASS RC-06');
 raw=Recorder(w.app.customSelect('SELECT token FROM reservation WHERE id=1',readsFrom:{w.app.reservation}).watchSingle().map((r)=>r.read<int>('token').toString()));await raw.waitFor('0');w.db.execute('UPDATE reservation SET token=1 WHERE id=1');await raw.quiet();raw.only({'0'});p.check(observer.select('SELECT token FROM reservation').single['token']==1,'raw write');w.app.notifyUpdates({TableUpdate('reservation')});await raw.waitFor('1');raw.only({'0','1'});print('PASS RC-07');
 await raw.close();raw=null;await rec.close();rec=null;await w.app.close();w=await open();rec=Recorder(w.watch());await rec.waitFor('1/1/1');await w.build(4);await rec.waitFor('2/2/2');rec.only({'1/1/1','2/2/2'});p.check(persisted()=='2/2/2','replacement');print('PASS RC-08');
 } catch(e,st) { outerFailure=FailureRecord("fixture",e,st); rethrow; } finally { await finishAsync(outerFailure, () async {await raw?.close();await rec?.close();observer.close();await w.app.close();dir.deleteSync(recursive:true);}, "fixture cleanup"); }
}
