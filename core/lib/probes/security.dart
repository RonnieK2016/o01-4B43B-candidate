import '../failures.dart';
import 'dart:io';
import 'dart:convert';
import 'package:sqlite3/sqlite3.dart';

// Test-only trusted schema, independent of the candidate database.
const ddl = [
  'CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT NOT NULL) STRICT',
  'CREATE TABLE metadata(fingerprint TEXT NOT NULL) STRICT',
  "CREATE TRIGGER protect BEFORE DELETE ON items BEGIN SELECT RAISE(ABORT,'denied'); END",
  "CREATE TRIGGER protect_update BEFORE UPDATE ON items WHEN allowed() IS NOT 1 BEGIN SELECT RAISE(ABORT,'denied'); END",
];
void require(bool b, String why) { if (!b) throw StateError(why); }
class Rejected implements Exception { final String reason; Rejected(this.reason); }
void reject(void Function() f, String reason) {
  try { f(); } on Rejected catch(e) { require(e.reason == reason, 'wrong rejection: ${e.reason}'); return; }
  throw StateError('expected rejection: $reason');
}
void configure(Database db) {
  db.execute('PRAGMA foreign_keys=ON; PRAGMA recursive_triggers=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF');
}
String snapshot(Database db) => jsonEncode(db.select('SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name').map((r)=>[r['type'],r['name'],r['tbl_name'],r['sql']]).toList());
void verify(Database db, String expected) {
  if(snapshot(db)!=expected) throw Rejected('schema');
  if(db.select('PRAGMA database_list').any((r)=>r['name']!='main' && r['name']!='temp')) throw Rejected('attachment');
  if(db.select('SELECT name FROM temp.sqlite_schema').isNotEmpty) throw Rejected('temp');
  for(final entry in {'foreign_keys':1,'recursive_triggers':1,'synchronous':2,'trusted_schema':0,'journal_mode':'wal'}.entries) {
    if(db.select('PRAGMA ${entry.key}').single.values.single!=entry.value) throw Rejected('configuration');
  }
}
// Only this test service owns the handle. No raw SQL command is accepted.
class Boundary {
  final Database _db; final String _expected;
  Boundary(this._db,this._expected);
  void dispatch(Map<String,Object?> command) {
    if(command.length!=2 || command['kind']!='add' || command['name'] is! String) throw Rejected('command');
    // Reservation prevents concurrent schema writes between verification and use.
    _db.execute('BEGIN IMMEDIATE');
    try {
      verify(_db,_expected);
      _db.execute('PRAGMA trusted_schema=ON');
      { FailureRecord? boundaryFailure; try { _db.execute('INSERT INTO items(name) VALUES(?)',[command['name']]); } catch(e,st){boundaryFailure=FailureRecord("security:43",e,st);rethrow;} finally {finishSync(boundaryFailure,(){ _db.execute('PRAGMA trusted_schema=OFF'); },"security:43 cleanup");} }
      _db.execute('COMMIT');
    } catch (e,st) { finishSync(FailureRecord('security rollback primary',e,st),(){_db.execute('ROLLBACK');},'security rollback'); rethrow; }
  }
}
void run(Directory workspace) {
  final reference=sqlite3.openInMemory();
  for(final sql in ddl) { reference.execute(sql); }
  final expected=snapshot(reference); reference.close();
  final dir=workspace.createTempSync('o01_security_');
  var passed=0;
  void probe(String id, void Function(Database,Boundary) test) {
    final db=sqlite3.open('${dir.path}/$id.sqlite');
    FailureRecord? innerFailure;
    try {
      configure(db);
      if(id=="S2-01") { print(db.select("SELECT sqlite_version(), sqlite_source_id()")); print(db.select("PRAGMA compile_options")); }
      for(final sql in ddl) { db.execute(sql); }
      db.execute("INSERT INTO metadata VALUES('expected')");
      db.createFunction(functionName:'allowed',argumentCount:const AllowedArgumentCount(0),deterministic:false,directOnly:false,function:(_)=>0);
      test(db,Boundary(db,expected));
      print('PASS $id'); passed++;
    } catch(e,st) { innerFailure=FailureRecord(id,e,st); rethrow; } finally { finishSync(innerFailure,db.close,"security fixture close"); }
  }
  void tamper(String id,String sql) => probe(id,(db,b){db.execute(sql);reject(()=>b.dispatch({'kind':'add','name':'x'}),'schema');require(db.select('SELECT count(*) AS n FROM items').single['n']==0,'unexpected mutation');});
  FailureRecord? outerFailure;
  try {
    probe('S2-01',(db,b){b.dispatch({'kind':'add','name':'ok'});require(db.select('SELECT name FROM items').single['name']=='ok','insert');});
    tamper('S2-02','DROP TRIGGER protect');
    tamper('S2-03','DROP TRIGGER protect; CREATE TRIGGER protect BEFORE DELETE ON items BEGIN SELECT 1; END');
    tamper('S2-04','CREATE TRIGGER extra AFTER INSERT ON items BEGIN SELECT 1; END');
    tamper('S2-05','CREATE VIEW extra AS SELECT * FROM items');
    tamper('S2-06','ALTER TABLE items ADD COLUMN extra TEXT');
    tamper('S2-07',"DROP TRIGGER protect; UPDATE metadata SET fingerprint='expected'");
    probe('S2-08',(db,b){db.execute('PRAGMA recursive_triggers=OFF');reject(()=>b.dispatch({'kind':'add','name':'x'}),'configuration');});
    probe('S2-09',(db,b){reject(()=>b.dispatch({'kind':'sql','sql':'DROP TABLE items'}),'command');verify(db,expected);});
    probe('S2-10',(db,b){const payload="x'); DROP TABLE items; --";b.dispatch({'kind':'add','name':payload});require(db.select('SELECT name FROM items').single['name']==payload,'payload changed');verify(db,expected);});
    probe('S2-11',(db,b){db.execute('CREATE TEMP TABLE items(id INTEGER,name TEXT)');reject(()=>b.dispatch({'kind':'add','name':'x'}),'temp');});
    probe('S2-12',(db,b){db.execute("ATTACH DATABASE ':memory:' AS extra");reject(()=>b.dispatch({'kind':'add','name':'x'}),'attachment');});
    probe('S2-13',(db,b){b.dispatch({'kind':'add','name':'x'});require(db.select('PRAGMA trusted_schema').single.values.single==0,'trust not reset');db.execute('PRAGMA trusted_schema=ON');{ FailureRecord? boundaryFailure; try {try {db.execute("UPDATE items SET name='bad'");throw StateError('guard bypass');} on SqliteException catch(e){require(e.toString().contains('denied'),'wrong error');}} catch(e,st){boundaryFailure=FailureRecord("security:82",e,st);rethrow;} finally {finishSync(boundaryFailure,(){db.execute('PRAGMA trusted_schema=OFF');},"security:82 cleanup");} }});
    print('PASS security $passed/13 (bounded fixture only)');
  } catch(e,st) { outerFailure=FailureRecord("fixture",e,st); rethrow; } finally { finishSync(outerFailure, () {dir.deleteSync(recursive:true);}, "fixture cleanup"); }
}
