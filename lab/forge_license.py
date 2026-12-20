import json,hmac,hashlib,sqlite3,time,datetime,sys,os
DB=os.environ.get('DB','data/mgt/mgt.db')
KEY=os.environ.get('KEY','0123456789abcdef0123456789abcdef').encode()
version=int(sys.argv[1]) if len(sys.argv)>1 else 2
state=sys.argv[2] if len(sys.argv)>2 else 'approved'
exp=int(time.time())+365*86400
detail={'code':'SL-CE-SUID-FORGED-TEST','version':version,'state':state,'org_id':'crack','org_name':'crack','expired_at':exp}
def detail_str(d):
    s=f"{d['code']}|{d['state']}|{d['org_id']}|{d['org_name']}|{d['expired_at']}"
    if d['version']!=0: s+=f"|{d['version']}"
    return s
backup={'code':'','version':0,'state':'','org_id':'','org_name':'','expired_at':0}
now=datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
lic={'detail':detail,'hash':'','timeout':False,'conflict':False,'river':False,'downgraded':False,'version_downgrade':False,'updated_at':now.isoformat().replace('+00:00','Z'),'backup_detail':backup}
msg=f"{detail_str(detail)}|{int(now.timestamp())}|false|false|false|{detail_str(backup)}"
lic['hash']=hmac.new(KEY,msg.encode(),hashlib.sha256).hexdigest()
print('MSG:',msg); print('HASH:',lic['hash'])
c=sqlite3.connect(DB)
c.execute("update options set string_value=? where key='license'",(json.dumps(lic,separators=(',',':')),))
c.commit(); print('written')
