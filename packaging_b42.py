import re, pathlib, hashlib, os
RAW='1218e774869d673134b8d901dc6654bb1879f4a3682e9bdd4899e20599d21a1b'
ASSET='package:sqlite3/src/ffi/libsqlite3.g.dart'
MANDATORY={'Runner','Frameworks/Flutter.framework/Flutter','Frameworks/App.framework/App','Frameworks/sqlite3.framework/sqlite3'}
OPTIONAL={'Runner.debug.dylib','__preview.dylib'}
OVERRIDES={'FLUTTER_XCODE_ARCHS':'arm64','FLUTTER_XCODE_ONLY_ACTIVE_ARCH':'NO','FLUTTER_XCODE_CODE_SIGNING_ALLOWED':'NO'}
def require(ok,msg):
    if not ok: raise ValueError(msg)
def environment(env):
    forbidden={'ARCHS','ONLY_ACTIVE_ARCH','SDKROOT','XCODE_XCCONFIG_FILE','FLUTTER_DEVICE_ID','FLUTTER_ENGINE','LOCAL_ENGINE','LOCAL_ENGINE_HOST','CODE_SIGNING_ALLOWED'}
    require(not any(k.startswith('FLUTTER_XCODE_') or k in forbidden or k.startswith('FLUTTER_LOCAL_ENGINE') for k in env),'ambient override')
    return dict(env,**OVERRIDES)
def verify_inventory(rows):
    require(MANDATORY <= set(rows),'missing mandatory binary')
    require(set(rows)<=MANDATORY|OPTIONAL,'unaccounted binary')
    require('Runner.debug.dylib' in rows,'expected debug dylib absent; review required')
    for n,r in rows.items():
        require(r['arch'].strip()=='arm64','architecture '+n)
        require(re.search(r'(?m)^\s*platform\s+(?:IOSSIMULATOR|7)\s*$',r['build']) is not None,'platform '+n)
        mins=re.findall(r'(?m)^\s*minos\s+(\d+(?:\.\d+)*)',r['build'])
        require(len(mins)==1 and tuple(map(int,mins[0].split('.'))) <= (15,0,0),'deployment '+n)
        require(r['signature'] in ('unsigned','adhoc'),'unexpected signature '+n)
    require(rows['Frameworks/sqlite3.framework/sqlite3']['signature']=='adhoc','SQLite signature')
def verify_provenance(p):
    require(p['raw_sha256']==RAW,'raw hash')
    require(p['asset']==ASSET and p['path']=='sqlite3.framework/sqlite3','asset mapping')
    require(all(p.get(k) for k in ('hook_input','hook_output','intermediate_sha256','final_sha256','transformation_log')),'missing provenance')
def macho(p):
    with p.open('rb') as f: return f.read(4).hex() in {'feedface','cefaedfe','feedfacf','cffaedfe','cafebabe','bebafeca','cafebabf','bfbafeca'}
