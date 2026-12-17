import 'dart:convert';
import 'dart:io';
import 'execution.dart';
Future<void> cli(String name,List<String> args) async {
 try {
  if(name!='probe' && args.isNotEmpty) throw ArgumentError('Unexpected arguments');
  final mode=name=='probe'?(args.isEmpty?'sqlite':args.single):name;
  final supervisor=Supervisor();
  final root=Directory(Platform.environment['O01_WORKSPACE']??Directory.systemTemp.path);
  var result=await supervisor.start(name,mode,root);
  if(result['status']=='unresolved') {
   print('O01_UNRESOLVED ${jsonEncode(result)}');
   result=await supervisor.completion!;
   result['deadlineExceeded']=true;
   exitCode=1;
  }
  print('O01_RESULT ${jsonEncode(result)}');
  if(result['status']!='completed') exitCode=1;
 } catch(e,st){stderr.writeln('$e\n$st');exitCode=1;}
}
