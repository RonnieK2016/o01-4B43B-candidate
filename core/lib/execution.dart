import 'dart:async';
import 'dart:io';
import 'dart:isolate';
import 'probes/boundary.dart' as boundary;
import 'probes/cancellation.dart' as cancellation;
import 'probes/cleanup.dart' as cleanup;
import 'probes/coordinator.dart' as coordinator;
import 'probes/probe.dart' as probe;
import 'probes/reactive.dart' as reactive;
import 'probes/reservation.dart' as reservation;
import 'probes/security.dart' as security;
import 'probes/transaction.dart' as transaction;

import 'dart:math';
import 'failures.dart';

class ExecutionContext {
  final String workspacePath, runId;
  const ExecutionContext(this.workspacePath,this.runId);
}
const initialMarkers = {
 'sqlite':'D32-02/04/07/08 partial; missing-function negative control passed',
 'drift':'D32-05/07 partial: Drift statement observed same-handle grant; reservation/exclusivity NOT demonstrated',
};
const groups = {'security':('S2',13),'transaction':('T2',13),'reservation':('R2',7),'coordinator':('C2',13),'boundary':('CB2',8),'cleanup':('NQ',7),'cancellation':('CU',8),'reactive':('RC',8)};
const expectedOrder = <String,List<String>>{
 'security': ['PASS S2-01', 'PASS S2-02', 'PASS S2-03', 'PASS S2-04', 'PASS S2-05', 'PASS S2-06', 'PASS S2-07', 'PASS S2-08', 'PASS S2-09', 'PASS S2-10', 'PASS S2-11', 'PASS S2-12', 'PASS S2-13'],
 'transaction': ['PASS T2-02', 'PASS T2-03', 'PASS T2-10', 'PASS T2-05', 'PASS T2-04', 'PASS T2-11', 'PASS T2-07', 'PASS T2-08', 'PASS T2-09', 'PASS T2-01', 'PASS T2-06', 'PASS T2-12', 'PASS T2-13'],
 'reservation': ['PASS R2-01', 'PASS R2-02', 'PASS R2-03', 'PASS R2-04', 'PASS R2-05', 'PASS R2-06', 'PASS R2-07'],
 'coordinator': ['PASS C2-01', 'PASS C2-11', 'PASS C2-02', 'PASS C2-03', 'PASS C2-04', 'PASS C2-05', 'PASS C2-06', 'PASS C2-07', 'PASS C2-08', 'PASS C2-09', 'PASS C2-10', 'PASS C2-12', 'PASS C2-13'],
 'boundary': ['PASS CB2-01', 'PASS CB2-02', 'PASS CB2-03', 'PASS CB2-04', 'PASS CB2-05', 'PASS CB2-06', 'PASS CB2-07', 'PASS CB2-08'],
 'cleanup': ['PASS NQ-01', 'PASS NQ-02', 'PASS NQ-03', 'PASS NQ-04', 'PASS NQ-05', 'PASS NQ-06', 'PASS NQ-07'],
 'cancellation': ['PASS CU-01', 'PASS CU-02', 'PASS CU-03', 'PASS CU-04', 'PASS CU-05', 'PASS CU-06', 'PASS CU-07', 'PASS CU-08'],
 'reactive': ['PASS RC-01', 'PASS RC-02', 'PASS RC-03', 'PASS RC-04', 'PASS RC-05', 'PASS RC-06', 'PASS RC-07', 'PASS RC-08'],
};
List<String> expected(String name,String mode) {
 if(name=='probe' && initialMarkers.containsKey(mode)) return [initialMarkers[mode]!];
 if(name!=mode || !groups.containsKey(name)) throw ArgumentError('Invalid probe/mode');
 return List<String>.of(expectedOrder[name]!);
}
List<String> validateMarkers(List<String> lines,List<String> wanted) {
 final actual=lines.where((s)=>RegExp(r'^PASS [A-Z][A-Z0-9]*-[0-9]+$').hasMatch(s)||initialMarkers.containsValue(s)).toList();
 return [if(actual.join('\n')!=wanted.join('\n')) 'Scenario sequence mismatch: expected $wanted; actual $actual'];
}
Future<Map<String,Object?>> worker(String name,String mode,ExecutionContext context) => capture(() async {
 final workspace=Directory(context.workspacePath);
      switch (name) {
        case 'security': security.run(workspace); break;
        case 'probe': await probe.run(mode, workspace); break;
        case 'transaction': await transaction.run(workspace); break;
        case 'reservation': await reservation.run(workspace); break;
        case 'coordinator': await coordinator.run(workspace); break;
        case 'boundary': await boundary.run(workspace); break;
        case 'cleanup': await cleanup.run(workspace); break;
        case 'cancellation': await cancellation.run(workspace); break;
        case 'reactive': await reactive.run(workspace); break;
        default: throw ArgumentError(name);
      }
},expected(name,mode));
Future<Map<String,Object?>> capture(Future<void> Function() body,List<String> wanted) async {
 final lines=<String>[]; FailureRecord? primary; final cleanup=<FailureRecord>[];
 void collect(Object e,StackTrace st) {
   if(e is FixtureFailure) {
     final p=e.primary; if(p!=null) {if(p.error is FixtureFailure){collect(p.error,p.stack);}else{primary=p;}}
     cleanup.addAll(e.cleanup);
   } else {primary=FailureRecord('probe',e,st);}
 }
 try {await runZoned(body,zoneSpecification:ZoneSpecification(print:(self,parent,zone,line){lines.add(line);parent.print(zone,line);}));}
 catch(e,st){collect(e,st);}
 final violations=validateMarkers(lines,wanted);
 return {'status':primary==null&&cleanup.isEmpty&&violations.isEmpty?'completed':'failed','primary':primary?.toJson(),'cleanup':cleanup.map((e)=>e.toJson()).toList(),'violations':violations,'lines':lines};
}
Future<Map<String,Object?>> isolatedWorker(String name,String mode,ExecutionContext context) => Isolate.run(()=>worker(name,mode,context));
class Supervisor {
 bool _busy=false;
 bool get busy=>_busy;
 Future<Map<String,Object?>>? _completion;
 Future<Map<String,Object?>>? get completion=>_completion;
 Future<Map<String,Object?>> start(String name,String mode,Directory root,{Duration deadline=const Duration(seconds:60),Future<Map<String,Object?>> Function(ExecutionContext)? testWorker,void Function(Directory)? testCleanup, String Function()? testId, void Function()? testFinalize}) async {
   final wanted=expected(name,mode);
   if(_busy) throw StateError('Execution already active or unresolved');
   _busy=true; _completion=null;
   String? id;
   final started=DateTime.now().toUtc().toIso8601String();
   late Directory workspace;
   Map<String,Object?> failure(String stage,Object e,StackTrace st)=>{'status':'failed','primary':FailureRecord(stage,e,st).toJson(),'cleanup':<Object>[],'violations':<String>[],'lines':<String>[]};
   Map<String,Object?> envelope(Map<String,Object?> result,String disposition)=>{...result,'runId':id,'probe':name,'mode':mode,'started':started,'finished':DateTime.now().toUtc().toIso8601String(),'workspace':disposition};
   try {
     id=testId?.call()??List.generate(16,(_)=>Random.secure().nextInt(256).toRadixString(16).padLeft(2,'0')).join();
     workspace=root.createTempSync('o01_');
   } catch(e,st) {
     _busy=false;
     final result=envelope(failure('initialization',e,st),'not-created');
     _completion=Future.value(result); return result;
   }
   final context=ExecutionContext(workspace.path,id);
   Future<Map<String,Object?>> finish() async {
     Map<String,Object?> result;
     try {result=await (testWorker!=null?testWorker(context):isolatedWorker(name,mode,context));}
     catch(e,st){result=failure('worker',e,st);}
     var disposition='retained';
     try {
       result=Map<String,Object?>.of(result);
       bool validFailure(Object? v)=>v is Map && ['stage','error','stack'].every((k)=>v[k] is String);
       if(!['completed','failed'].contains(result['status']) || !result.containsKey('primary') || (result['primary']!=null&&!validFailure(result['primary'])) || result['cleanup'] is! List || !(result['cleanup'] as List).every(validFailure) || result['lines'] is! List || !(result['lines'] as List).every((v)=>v is String) || result['violations'] is! List || !(result['violations'] as List).every((v)=>v is String)) throw StateError('Malformed worker result');
       final violations=validateMarkers((result['lines'] as List).cast<String>(),wanted);
       if(result['status']=='completed' && (violations.isNotEmpty || result['primary']!=null || (result['cleanup'] as List).isNotEmpty || (result['violations'] as List).isNotEmpty)) {result['status']='failed';result['violations']=[...(result['violations'] as List),...violations,'Inconsistent success'];}
     } catch(e,st) {result=failure('worker-result',e,st);}
     try {
       testFinalize?.call();
       if(result['status']=='completed') {
         try {if(workspace.listSync().isNotEmpty) throw StateError('Residual fixture files'); if(testCleanup!=null){testCleanup(workspace);}else{workspace.deleteSync();} if(workspace.existsSync()) throw StateError('Workspace still exists'); disposition='deleted';}
         catch(e,st){result['status']='failed';result['cleanup']=[...(result['cleanup'] as List),FailureRecord('workspace',e,st).toJson()];}
       }
       final terminal=envelope(result,disposition); _busy=false; return terminal;
     } catch(e,st) {
       // Fail closed: worker completed, but finalization is not established.
       return envelope({...result,'status':'failed','cleanup':[...(result['cleanup'] as List),FailureRecord('finalization',e,st).toJson()],'admissionBlocked':true},'quarantined');
     }
   }
   final pending=finish(); _completion=pending;
   return pending.timeout(deadline,onTimeout:()=>{'status':'unresolved','runId':id,'probe':name,'mode':mode,'started':started,'workspace':'active','nativeStopped':false});
 }
}
