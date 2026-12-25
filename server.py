"""Gagani Shop licensing demo backed by persistent PostgreSQL."""
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import psycopg

TOKEN=os.environ.get('GAGANI_ADMIN_TOKEN','')
DATABASE_URL=os.environ.get('DATABASE_URL','')
if len(TOKEN)<32 or not DATABASE_URL.startswith(('postgresql://','postgres://')):
    raise SystemExit('Configure GAGANI_ADMIN_TOKEN (32+ chars) and DATABASE_URL in Render Environment')

def connect():return psycopg.connect(DATABASE_URL,connect_timeout=10)
def digest(key):return hashlib.sha256(key.strip().encode()).hexdigest()
def now():return dt.datetime.now(dt.timezone.utc)
with connect() as conn:
    conn.execute('''CREATE TABLE IF NOT EXISTS licenses (
      key_hash TEXT PRIMARY KEY,
      expires TIMESTAMPTZ,
      device TEXT,
      revoked BOOLEAN NOT NULL DEFAULT FALSE
    )''')
class API(BaseHTTPRequestHandler):
    def reply(self,status,data):
        body=json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers();self.wfile.write(body)
    def do_GET(self):
        if self.path!='/health':return self.reply(404,{'error':'not found'})
        try:
            with connect() as conn:conn.execute('SELECT 1').fetchone()
            return self.reply(200,{'status':'ok','database':'connected'})
        except psycopg.Error:return self.reply(503,{'status':'error','database':'unavailable'})
    def do_POST(self):
        try:
            length=int(self.headers.get('Content-Length','0'))
            if length<1 or length>4096:return self.reply(413,{'error':'invalid request size'})
            data=json.loads(self.rfile.read(length))
            if not isinstance(data,dict):raise ValueError()
        except (ValueError,TypeError):return self.reply(400,{'error':'invalid JSON'})
        if self.path.startswith('/admin/'):
            if not hmac.compare_digest(self.headers.get('Authorization',''),'Bearer '+TOKEN):
                return self.reply(403,{'error':'forbidden'})
        try:
            if self.path=='/validate':
                key=data.get('key');device=data.get('device')
                if not isinstance(key,str) or not 1<=len(key)<=128 or not isinstance(device,str) or not 1<=len(device)<=128:
                    return self.reply(400,{'error':'invalid fields'})
                with connect() as conn:
                    row=conn.execute('SELECT expires,device,revoked FROM licenses WHERE key_hash=%s FOR UPDATE',(digest(key),)).fetchone()
                    if not row:return self.reply(200,{'valid':False,'reason':'Invalid key'})
                    exp,bound,revoked=row
                    if revoked:return self.reply(200,{'valid':False,'reason':'Revoked'})
                    if exp and exp<=now():return self.reply(200,{'valid':False,'reason':'Expired'})
                    if bound and bound!=device:return self.reply(200,{'valid':False,'reason':'Device mismatch'})
                    if not bound:conn.execute('UPDATE licenses SET device=%s WHERE key_hash=%s',(device,digest(key)))
                return self.reply(200,{'valid':True,'expires':exp.isoformat() if exp else None})
            if self.path=='/admin/create':
                days=data.get('days')
                if days is not None and (type(days)!=int or days not in (1,7,30)):
                    return self.reply(400,{'error':'invalid duration'})
                key='GAGANI-'+secrets.token_hex(8).upper()+'-'+secrets.token_hex(8).upper()
                exp=now()+dt.timedelta(days=days) if days else None
                with connect() as conn:conn.execute('INSERT INTO licenses(key_hash,expires) VALUES(%s,%s)',(digest(key),exp))
                return self.reply(200,{'key':key,'expires':exp.isoformat() if exp else None})
            if self.path in ('/admin/revoke','/admin/reset'):
                key=data.get('key')
                if not isinstance(key,str) or not 1<=len(key)<=128:return self.reply(400,{'error':'invalid key'})
                with connect() as conn:
                    if self.path.endswith('revoke'):
                        result=conn.execute('UPDATE licenses SET revoked=TRUE WHERE key_hash=%s',(digest(key),))
                    else:result=conn.execute('UPDATE licenses SET device=NULL WHERE key_hash=%s',(digest(key),))
                    changed=result.rowcount
                return self.reply(200,{'updated':bool(changed)})
            return self.reply(404,{'error':'not found'})
        except psycopg.Error:return self.reply(503,{'error':'database temporarily unavailable'})
    def log_message(self,*args):pass
if __name__=='__main__':
    port=int(os.environ.get('PORT','8765'))
    print('Gagani Neon license demo listening on',port,flush=True)
    ThreadingHTTPServer(('0.0.0.0',port),API).serve_forever()
