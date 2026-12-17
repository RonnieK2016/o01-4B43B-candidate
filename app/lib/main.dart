// Temporary feasibility-only compatibility exception; migrate separately.
// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'session.dart';

void main() => runApp(MaterialApp(home: Harness(owner: SessionOwner())));
class SessionOwner extends ChangeNotifier {
  Session? _session;
  Session? get session => _session;
  String state = 'initializing';
  Snapshot? snapshot;
  bool running = false;
  Future<void>? _initialization;
  SessionOwner({Session? session}) : _session = session { if(session != null) state='ready'; }
  Future<void> initialize() => _initialization ??= _initialize();
  Future<void> _initialize() async {
    if (_session != null) return;
    try { _session = Session(await initializeWorkspace(getApplicationSupportDirectory)); state='ready'; }
    catch(e) { state='Initialization failed: $e'; }
    notifyListeners();
  }
  bool get enabled => session != null && !running && !session!.busy;
  Future<void> run(String choice) async {
    if (!enabled) return;
    running=true; state='running'; snapshot=null; notifyListeners();
    try { await session!.run(['sqlite','drift'].contains(choice)?'probe':choice,choice,(result){snapshot=result; state='${result['status']}'; notifyListeners();}); }
    catch(e) {state='Failed: $e';}
    finally {running=false; notifyListeners();}
  }
}
class Harness extends StatefulWidget {
  final SessionOwner owner;
  const Harness({super.key,required this.owner});
  @override State<Harness> createState() => _HarnessState();
}
class _HarnessState extends State<Harness> {
  String choice='sqlite', exportStatus='';
  static const choices = ['sqlite','drift','security','transaction','reservation','coordinator','boundary','cleanup','cancellation','reactive'];
  @override void initState(){super.initState(); widget.owner.initialize();}
  @override Widget build(BuildContext context) => ListenableBuilder(listenable:widget.owner,builder:(context,child){
    final owner=widget.owner; final snapshot=owner.snapshot;
    return Scaffold(appBar:AppBar(title:const Text('O-01 feasibility — R3.1')),body:Padding(padding:const EdgeInsets.all(16),child:Column(crossAxisAlignment:CrossAxisAlignment.start,children:[
      Text(owner.state), DropdownButton<String>(value:choice,items:choices.map((v)=>DropdownMenuItem(value:v,child:Text(v))).toList(),onChanged:owner.enabled?(v)=>setState(()=>choice=v!):null),
      ElevatedButton(onPressed:owner.enabled?()=>owner.run(choice):null,child:const Text('Run probe')),
      ElevatedButton(onPressed:snapshot==null?null:() async {try {await Clipboard.setData(ClipboardData(text:owner.session!.encode(snapshot))); if(mounted)setState(()=>exportStatus='Copied');} catch(e){if(mounted)setState(()=>exportStatus='Export failed: $e');}},child:const Text('Copy JSON evidence')),
      Text(exportStatus), Expanded(child:SingleChildScrollView(child:SelectableText(snapshot==null?'No result':owner.session!.encode(snapshot))))
    ])));
  });
}
