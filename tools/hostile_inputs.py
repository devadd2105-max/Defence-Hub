"""Feed every tool hostile files and report any that crash or hang."""
import os, subprocess, json, gzip, struct, random, shutil, zipfile, io, resource, sys, tempfile
# Usage: python3 tools/hostile_inputs.py FOLDER   (the folder that holds every tool's clone, side by side)
H=os.path.abspath(sys.argv[1] if len(sys.argv)>1 else '..'); D=H; M=H+'/Defence-Hub/modules'
random.seed(1)
base=tempfile.mkdtemp()
cases={
 'empty':b'',
 'binary':bytes(random.randrange(256) for _ in range(4000)),
 'deepjson':b'['*200000,
 'deepjson_line':b'{"a":'*100000+b'1'+b'}'*100000+b'\n',
 'wrongtypes':b'{"EventID": {"x":1}, "Channel": 5, "Hostname": ["a"], "CommandLine": 7, "TimeCreated": {}, "@timestamp": 99999999999999999999, "schema":"defence-alert/1", "severity": [], "time": 5}\n[1,2]\n"str"\nnull\n5\n',
 'nulls':b'{"EventID":1,"Channel":null,"Hostname":null,"CommandLine":null,"Image":null,"UtcTime":null,"User":null}\n'*3,
 'badutf':b'\xff\xfe\x00bad \x80\x81 line 10.0.0.1 Failed password for root from 1.2.3.4 port 22 ssh2\n',
 'badtime':b'Feb 30 99:99:99 host sshd[1]: Failed password for root from 999.999.999.999 port 99999 ssh2\n1.2.3.4 - - [99/Zzz/9999:99:99:99 +9999] "GET / HTTP/1.1" 200 1\n',
 'csvjunk':b'time,src,dst,user,ip\n"unclosed,1,2\n,,,,,,,,,,,,\nx,y\n'+b'a'*200000+b',1,2,3,4\n',
 'bigline':b'A'*5_000_000+b'\n',
 'truncpcap':struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,65535,1)+struct.pack('<IIII',1,1,4000000000,60)+b'\x00'*10,
 'html':b'<script>alert(1)</script>\n',
}
ext={'empty':['json','log','csv','txt'], 'truncpcap':['pcap'], 'csvjunk':['csv'], 'deepjson':['json'], 'deepjson_line':['json','jsonl'],'wrongtypes':['json','jsonl'],'nulls':['json'],'binary':['json','log','pcap','eml','csv','rules'], 'badutf':['log','txt'],'badtime':['log'],'bigline':['log','txt'],'html':['log','eml','txt']}
files=[]
for n,b in cases.items():
    for e in ext[n]:
        d=f'{base}/{n}.{e}'; os.makedirs(d); p=f'{d}/x.{e}'; open(p,'wb').write(b); files.append((f'{n}.{e}',d,p))
T={ # tool: (cwd, argv-before, wants_dir, argv-after)
 'host-watch':(H+'/Host-Watch',['hostwatch','check'],False,[]),
 'hop-watch':(H+'/Hop-Watch',['hopwatch','check'],False,[]),
 'access-audit':(D+'/Access-Audit',['accessaudit','check','--signins'],False,[]),
 'log-lens':(D+'/Log-Lens',['loglens','scan'],False,[]),
 'domain-sift':(D+'/Domain-Sift',['domainsift','scan'],False,[]),
 'mail-trace':(D+'/Mail-Trace',['mailtrace','scan'],False,[]),
 'packet-trail':(D+'/Packet-Trail',['packettrail','scan'],False,[]),
 'firewall-lint':(D+'/Firewall-Lint',['fwlint','check'],False,[]),
 'secret-sweep':(D+'/Secret-Sweep',['secretsweep','scan'],True,[]),
 'dep-audit':(D+'/Dep-Audit',['depaudit','scan'],True,[]),
 'web-guard':(D+'/Web-Guard',['webguard','check'],False,[]),
 'login-shield':(H+'/Login-Shield',['loginshield','replay'],False,[]),
 'front-gate':(H+'/Front-Gate',['frontgate','check'],False,[]),
 'reflex':(H+'/Reflex',['reflex','run'],False,[]),
 'wire-watch':(D+'/Wire-Watch',['wirewatch','detect'],False,[]),
 'safe-triage':(D+'/Safe-Triage',['triage','scan'],False,[]),
 'defence-hub':(H+'/Defence-Hub',['defencehub','run'],False,[]),
 'flood-watch':(M+'/flood-watch',['floodwatch'],False,[]),
 'cloud-lint':(M+'/cloud-lint',['cloudlint'],False,[]),
 'data-sweep':(M+'/data-sweep',['datasweep'],True,[]),
 'vendor-watch':(M+'/vendor-watch',['vendorwatch','--accounts'],False,[]),
 'scam-check':(M+'/scam-check',['scamcheck'],False,[]),
 'phone-check':(M+'/phone-check',['phonecheck','--facts'],False,[]),
}
def limit(): resource.setrlimit(resource.RLIMIT_AS,(2_000_000_000,)*2)
res={}
for t,(cwd,a,wd,after) in T.items():
    if not os.path.isdir(cwd): print('skipped, not cloned:',cwd); continue
    for name,d,p in files:
        try:
            r=subprocess.run(['python3','-B','-m',a[0],*a[1:],d if wd else p,*after],cwd=cwd,capture_output=True,timeout=40,preexec_fn=limit)
            err=r.stderr.decode('utf-8','replace')
            if 'Traceback' in err:
                last=err.strip().splitlines()[-1][:110]
                res.setdefault((t,last.split(':')[0]),[]).append((name,last))
        except subprocess.TimeoutExpired:
            res.setdefault((t,'TIMEOUT'),[]).append((name,'over 40 s'))
for (t,k),v in res.items(): print(f'{t:14} {len(v):2}x {v[0][1]}   [{", ".join(x[0] for x in v[:4])}]')
print(len(files),'files,',len(T),'tools,',len(res),'distinct failures'); sys.exit(1 if res else 0)
