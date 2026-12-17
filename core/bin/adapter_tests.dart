import 'dart:async';
import 'dart:io';
import '../lib/execution.dart';
import '../lib/failures.dart';
void record(Object? value,String stage,String error,String frame){
 final m=value as Map;check(m['stage']==stage&&m['error']==error&&(m['stack'] as String).contains(frame));
}
void primaryThrow()=>throw StateError('primary');
void cleanupThrow()=>throw StateError('cleanup');
void check(bool v){if(!v) throw StateError('adapter assertion failed');}
Future<void> main() async {
 final root=Directory.systemTemp.createTempSync('adapter_tests_');
 final s=Supervisor();
 Future<Map<String,Object?>> good(ExecutionContext c)=>capture(() async {for(final marker in expected('reactive','reactive')){print(marker);}},expected('reactive','reactive'));
 Future<Map<String,Object?>> run({Future<Map<String,Object?>> Function(ExecutionContext)? w,void Function(Directory)? clean})=>s.start('reactive','reactive',root,testWorker:w??good,testCleanup:clean);
 void pass(int n)=>print('PASS EX4B-${n.toString().padLeft(2,'0')}');
 try {
 final a=await run();check(a['status']=='completed'&&a['workspace']=='deleted');pass(1);
 check((await capture(() async {},['PASS RC-01']))['status']=='failed');pass(2);
 for(final lines in [['PASS RC-01','PASS RC-01'],['PASS RC-02']]){check((await capture(() async {for(final l in lines){print(l);}},['PASS RC-01']))['status']=='failed');}check(validateMarkers(['PASS RC-02','PASS RC-01'],['PASS RC-01','PASS RC-02']).isNotEmpty);check(validateMarkers(['PASS T2-02','PASS T2-01'],['PASS T2-02','PASS T2-01']).isEmpty);pass(3);
 final p=await capture(() async {primaryThrow();},[]);check(p['primary']!=null&&(p['cleanup'] as List).isEmpty);record(p['primary'],'probe','Bad state: primary','primaryThrow');check(p['status']=='failed');pass(4);
 final c=await capture(() async {finishSync(null,cleanupThrow,'fixture');},[]);check(c['primary']==null&&(c['cleanup'] as List).length==1);record((c['cleanup'] as List).single,'fixture','Bad state: cleanup','cleanupThrow');check(c['status']=='failed');pass(5);
 final both=await capture(() async {FailureRecord? primary;try{primaryThrow();}catch(e,st){primary=FailureRecord('fixture',e,st);rethrow;}finally{finishSync(primary,cleanupThrow,'fixture');}},[]);check(both['primary']!=null&&(both['cleanup'] as List).length==1);record(both['primary'],'fixture','Bad state: primary','primaryThrow');record((both['cleanup'] as List).single,'fixture','Bad state: cleanup','cleanupThrow');check(both['status']=='failed');pass(6);
 final gate=Completer<Map<String,Object?>>();final u=await s.start('reactive','reactive',root,deadline:Duration.zero,testWorker:(_)=>gate.future);check(u['status']=='unresolved'&&s.busy);pass(7);
 var refused=false;try{await run();}on StateError{refused=true;}check(refused&&s.busy);pass(8);
 gate.complete(await good(ExecutionContext('','')));final terminal=await s.completion!;check(terminal['runId']==u['runId']&&!s.busy&&terminal['status']=='completed');pass(9);
 final f=await run(clean:(_)=>throw StateError('workspace'));check(f['status']=='failed'&&f['workspace']=='retained');pass(10);
 var invalid=false;try{await s.start('probe','bad',root);}on ArgumentError{invalid=true;}check(invalid&&!s.busy);pass(11);
 final paths=<String>[];Future<Map<String,Object?>> track(ExecutionContext c){paths.add(c.workspacePath);return good(c);}final x=await run(w:track),y=await run(w:track);check(x['runId']!=y['runId']&&paths[0]!=paths[1]);pass(12);
 final malformed=await run(w:(_) async=>{'status':'completed'});check(malformed['status']=='failed'&&!s.busy);check((malformed['primary'] as Map)['stage']=='worker-result');pass(13);
 final init=await s.start('reactive','reactive',root,testId:()=>throw StateError('id failure'));check(init['status']=='failed'&&init['workspace']=='not-created'&&!s.busy);check((init['primary'] as Map)['stage']=='initialization');pass(14);
 final late=Completer<Map<String,Object?>>();final pending=await s.start('reactive','reactive',root,deadline:Duration.zero,testWorker:(_)=>late.future);check(pending['status']=='unresolved'&&s.busy);late.completeError(StateError('late failure'));final reconciled=await s.completion!;check(reconciled['runId']==pending['runId']&&reconciled['status']=='failed'&&!s.busy);pass(15);
 final nested=await capture(() async {FailureRecord? outer;try{FailureRecord? inner;try{primaryThrow();}catch(e,st){inner=FailureRecord('inner',e,st);rethrow;}finally{finishSync(inner,cleanupThrow,'inner cleanup');}}catch(e,st){outer=FailureRecord('outer',e,st);rethrow;}finally{await finishAsync(outer,() async {cleanupThrow();},'outer cleanup');}},[]);
 record(nested['primary'],'inner','Bad state: primary','primaryThrow');final failures=nested['cleanup'] as List;check(failures.length==2&&nested['status']=='failed');record(failures[0],'inner cleanup','Bad state: cleanup','cleanupThrow');record(failures[1],'outer cleanup','Bad state: cleanup','cleanupThrow');pass(16);
 final finalizer=await s.start('reactive','reactive',root,testWorker:good,testFinalize:()=>throw StateError('finalizer'));check(finalizer['status']=='failed'&&finalizer['admissionBlocked']==true&&s.busy);var blocked=false;try{await run();}on StateError{blocked=true;}check(blocked);pass(17);
 }finally{root.deleteSync(recursive:true);}
}
