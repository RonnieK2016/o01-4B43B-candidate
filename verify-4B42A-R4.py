import hashlib,json,zipfile,pathlib,sys,unittest
R=pathlib.Path(__file__).resolve().parent
H=lambda b:hashlib.sha256(b).hexdigest()
def require(ok,msg):
    if not ok: raise ValueError(msg)
def check_archive(z,manifest):
    names=z.namelist(); require(len(names)==len(set(names)), 'duplicate entries'); require(z.testzip() is None,'CRC'); require(set(names)==set(manifest)|{'archive-manifest.json'},'membership'); require(all(H(z.read(n))==v for n,v in manifest.items()),'hash mismatch')
def main():
    m=json.loads((R/'manifest-4B42A-R4.json').read_bytes()); require(all(H((R/n).read_bytes())==v['sha256'] for n,v in m.items()),'candidate mismatch')
    import subprocess
    for n,v in m.items():
        require(H(subprocess.check_output(['git','cat-file','blob','HEAD:'+n],cwd=R))==v['sha256'],'Git blob mismatch '+n)
        a=subprocess.check_output(['git','check-attr','-z','text','filter','working-tree-encoding','ident','--',n],cwd=R).decode().split('\0'); require(all(a[i+2]=='unset' for i in range(0,len(a)-1,3)),'attributes '+n)
    with zipfile.ZipFile(R/'references/4B42A-R3-inner-evidence.zip') as z:
        check_archive(z,json.loads(z.read('archive-manifest.json')))
        b=z.read('source-manifest.json'); require(H(b)=='310d82656e6556f38ede3f5e36a0da3ac491835c84fb4b22067881d74799da6c','source identity'); s=json.loads(b); require(s==json.loads((R/'references/4B42A-R3-reviewed-source.json').read_bytes()),'source baseline'); require(all(H(z.read('flutter-source/'+n))==v for n,v in s.items()),'source hash')
    print(f'PASS: {len(m)} Git/checkout inputs; {len(s)} source fingerprints; evidence archive integrity. No mobile commands executed.')
if __name__=='__main__': main()
