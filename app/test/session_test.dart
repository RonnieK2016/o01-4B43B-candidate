import 'package:flutter_test/flutter_test.dart';
import 'package:o01_flutter_feasibility/session.dart';
void main() {
  test('FA-T01 snapshot is recursively immutable and detached', () {
    final source = {'lines': ['a'], 'nested': {'status':'ok'}};
    final snapshot = freeze(source) as Map<String,Object?>;
    (source['lines'] as List).add('b');
    expect(snapshot['lines'], ['a']);
    expect(() => snapshot['x']=1, throwsUnsupportedError);
    expect(() => (snapshot['lines'] as List).add('c'), throwsUnsupportedError);
    expect(() => (snapshot['nested'] as Map)['status']='bad', throwsUnsupportedError);
  });
}
