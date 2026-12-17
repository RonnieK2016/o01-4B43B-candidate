import '../failures.dart';
import 'dart:io';
import 'dart:typed_data';
import 'package:sqlite3/sqlite3.dart';
import 'package:drift/drift.dart';
import 'package:drift/native.dart';

void check(bool ok, String message) { if (!ok) throw StateError(message); }
void denied(void Function() f, String expected) {
  try { f(); } on SqliteException catch (e) {
    check(e.toString().toLowerCase().contains(expected.toLowerCase()), 'Unexpected rejection: $e'); return;
  }
  throw StateError('Unexpected success: $expected');
}
bool equal(Object? a, Object? b) {
  if (a is Uint8List && b is Uint8List) {
    return a.length == b.length && List.generate(a.length, (i) => a[i] == b[i]).every((x) => x);
  }
  return a.runtimeType == b.runtimeType && a == b;
}
class Fixture {
  final Database db;
  List<Object?>? _grant;
  Fixture(this.db) {
    db.execute('PRAGMA foreign_keys=ON; PRAGMA recursive_triggers=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=ON');
    db.execute('CREATE TABLE v(id INTEGER PRIMARY KEY, status TEXT NOT NULL CHECK(status IN (\'draft\',\'published\'))) STRICT; CREATE UNIQUE INDEX one_draft ON v(status) WHERE status=\'draft\'; CREATE TABLE c(id BLOB PRIMARY KEY NOT NULL, parent INTEGER NOT NULL REFERENCES v(id), n INTEGER NOT NULL, digest BLOB NOT NULL, txt TEXT, opt TEXT) STRICT; CREATE TABLE deferred_child(id INTEGER PRIMARY KEY, parent INTEGER REFERENCES v(id) DEFERRABLE INITIALLY DEFERRED) STRICT;');
    db.execute("INSERT INTO v VALUES(1,'draft'),(2,'published')");
    register(false);
    db.execute("CREATE TRIGGER c_insert BEFORE INSERT ON c WHEN (SELECT status FROM v WHERE id=NEW.parent)='published' AND allowed('insert',NEW.id,NEW.parent,NEW.n,NEW.digest,NEW.txt,NEW.opt) IS NOT 1 BEGIN SELECT RAISE(ABORT,'denied'); END; CREATE TRIGGER c_update BEFORE UPDATE ON c WHEN (SELECT status FROM v WHERE id=OLD.parent)='published' OR (SELECT status FROM v WHERE id=NEW.parent)='published' BEGIN SELECT RAISE(ABORT,'denied'); END; CREATE TRIGGER c_delete BEFORE DELETE ON c WHEN (SELECT status FROM v WHERE id=OLD.parent)='published' BEGIN SELECT RAISE(ABORT,'denied'); END;");
  }
  void register(bool directOnly) {
    db.createFunction(functionName:'allowed', argumentCount: const AllowedArgumentCount(7), deterministic:false, directOnly:directOnly, function:(args) {
      final g = _grant;
      return g != null && args.length == g.length && List.generate(g.length,(i)=>equal(args[i],g[i])).every((x)=>x) ? 1 : 0;
    });
  }
  void insert(List<Object?> row) => db.execute('INSERT INTO c VALUES(?,?,?,?,?,?)',row);
  void authorized(List<Object?> row) {
    check(_grant == null,'nested grant');
    _grant = ['insert', ...row.map((v)=>v is Uint8List ? Uint8List.fromList(v) : v)];
    try { insert(row); } finally { _grant=null; }
  }
}
List<Object?> row(int id, int n) => [Uint8List.fromList(List.filled(16,id)),2,n,Uint8List(32),'é\u0000漢',null];
Future<void> run(String mode, Directory workspace) async {
  final dir=workspace.createTempSync('o01_');
  final path='${dir.path}/probe.sqlite';
  final db=sqlite3.open(path);
  var driftOwns=false;
  FailureRecord? outerFailure;
  try {
    final f=Fixture(db);
    print('OS ${Platform.operatingSystem} ${Platform.operatingSystemVersion}; Dart ${Platform.version}');
    for(final q in ['SELECT sqlite_version(), sqlite_source_id()','PRAGMA compile_options','PRAGMA foreign_keys','PRAGMA recursive_triggers','PRAGMA journal_mode','PRAGMA synchronous','PRAGMA trusted_schema']) { print('$q: ${db.select(q)}'); }
    final r=row(1,9223372036854775807);
    if(mode=='sqlite') {
      denied(()=>f.insert(r),'denied');
      f.register(true); denied(()=>f.authorized(r),'unsafe use');
      f.register(false); db.execute('PRAGMA trusted_schema=OFF'); denied(()=>f.authorized(r),'unsafe use');
      db.execute('PRAGMA trusted_schema=ON');
      f.authorized(r); f.authorized(row(2,-9223372036854775807-1));
      check(db.select('SELECT n FROM c ORDER BY n').first['n']==-9223372036854775807-1,'int64');
      denied(()=>f.insert(row(3,0)),'denied');
      denied(()=>db.execute('UPDATE c SET n=0'),'denied');
      denied(()=>db.execute('DELETE FROM c'),'denied');
      final other=sqlite3.open(path);
      { FailureRecord? boundaryFailure; try { denied(()=>other.execute('INSERT INTO c VALUES(?,?,?,?,?,?)',row(3,0)),'no such function'); } catch(e,st){boundaryFailure=FailureRecord("probe:67",e,st);rethrow;} finally {finishSync(boundaryFailure,(){other.dispose();},"probe:67 cleanup");} }
      db.execute('BEGIN IMMEDIATE');
      { FailureRecord? boundaryFailure; try { db.execute('INSERT INTO deferred_child VALUES(1,999)'); denied(()=>db.execute('COMMIT'),'foreign key'); } catch(e,st){boundaryFailure=FailureRecord("probe:69",e,st);rethrow;} finally {finishSync(boundaryFailure,(){db.execute('ROLLBACK');},"probe:69 cleanup");} }
      check(db.select('SELECT count(*) AS n FROM deferred_child').single['n']==0,'rollback');
      print('D32-02/04/07/08 partial; missing-function negative control passed');
    } else if(mode=='drift') {
      final executor=NativeDatabase.opened(db);
      driftOwns=true;
      final app=ProbeDb(executor);
      FailureRecord? innerFailure;
      try {
        await app.customSelect('SELECT 1').get();
        // No raw BEGIN while Drift owns a transaction. This tests same-handle callback only.
        await app.transaction(() async {
          f._grant=['insert',...r];
          try { await app.customStatement('INSERT INTO c VALUES(?,?,?,?,?,?)',r); } finally {f._grant=null;}
          check((await app.customSelect('SELECT count(*) AS n FROM c').getSingle()).read<int>('n')==1,'same handle');
        });
        print('D32-05/07 partial: Drift statement observed same-handle grant; reservation/exclusivity NOT demonstrated');
      } catch(e,st) { innerFailure=FailureRecord("drift fixture",e,st); rethrow; } finally { await finishAsync(innerFailure,app.close,"drift close"); }
    } else {throw ArgumentError('Use sqlite or drift');}
  } catch(e,st) { outerFailure=FailureRecord("fixture",e,st); rethrow; } finally { await finishAsync(outerFailure, () async { if(!driftOwns) db.dispose(); dir.deleteSync(recursive:true); }, "fixture cleanup"); }
}
class ProbeDb extends GeneratedDatabase {
  ProbeDb(QueryExecutor e):super(e);
  @override int get schemaVersion=>1;
  @override Iterable<TableInfo> get allTables=>const [];
  @override List<DatabaseSchemaEntity> get allSchemaEntities=>const [];
  @override MigrationStrategy get migration=>MigrationStrategy(onCreate: (_) async {}, onUpgrade: (_,__,___) async {});
}
