"""Gagani Shop license API - hosting demonstration only; ephemeral SQLite."""
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN=os.environ.get('GAGANI_ADMIN_TOKEN','')
if len(TOKEN)<32: raise SystemExit('GAGANI_ADMIN_TOKEN must contain at least 32 characters')
DB=os.environ.get('GAGANI_DB','/tmp/gagani_licenses.sqlite3')
with sqlite3.connect(DB) as c:
    c.execute('CREATE TABLE IF NOT EXISTS licenses (hash TEXT PRIMARY KEY, expires TEXT, device TEXT, revoked INTEGER NOT NULL DEFAULT 0)')
def digest(key):return hashlib.sha256(key.strip().encode()).hexdigest()
def now():return dt.datetime.now(dt.timezone.utc)
class API(BaseHTTPRequestHandler):
    def reply(self,status,data):
        body=json.dumps(data).encode()
        self.send_response(status)
        for k,v in {'Content-Type':'application/json','Cache-Control':'no-store','Content-Length':str(len(body))}.items():self.send_header(k,v)
        self.end_headers();self.wfile.write(body)
    def do_GET(self):
        return self.reply(200,{'status':'ok','service':'gagani-license-demo'}) if self.path=='/health' else self.reply(404,{'error':'not found'})
    def do_POST(self):
        try:
            size=int(self.headers.get('Content-Length','0'))
            if size<1 or size>4096:return self.reply(413,{'error':'invalid request size'})
            data=json.loads(self.rfile.read(size))
            if not isinstance(data,dict):raise ValueError()
        except (ValueError,TypeError):return self.reply(400,{'error':'invalid JSON'})
        if self.path.startswith('/admin/'):
            auth=self.headers.get('Authorization','')
            if not hmac.compare_digest(auth,'Bearer '+TOKEN):return self.reply(403,{'error':'forbidden'})
        if self.path=='/validate':
            key=data.get('key');device=data.get('device')
            if not isinstance(key,str) or not 1<=len(key)<=128 or not isinstance(device,str) or not 1<=len(device)<=128:return self.reply(400,{'error':'invalid fields'})
            with sqlite3.connect(DB,timeout=10) as c:
                c.execute('BEGIN IMMEDIATE')
                row=c.execute('SELECT expires,device,revoked FROM licenses WHERE hash=?',(digest(key),)).fetchone()
                if not row:return self.reply(200,{'valid':False,'reason':'Invalid key'})
                exp,bound,revoked=row
                if revoked:return self.reply(200,{'valid':False,'reason':'Revoked'})
                if exp and dt.datetime.fromisoformat(exp)<=now():return self.reply(200,{'valid':False,'reason':'Expired'})
                if bound and bound!=device:return self.reply(200,{'valid':False,'reason':'Device mismatch'})
                if not bound:c.execute('UPDATE licenses SET device=? WHERE hash=?',(device,digest(key)))
            return self.reply(200,{'valid':True,'expires':exp})
        if self.path=='/admin/create':
            days=data.get('days')
            if days is not None and (type(days)!=int or days not in (1,7,30)):return self.reply(400,{'error':'invalid duration'})
            key='GAGANI-'+secrets.token_hex(8).upper()+'-'+secrets.token_hex(8).upper()
            exp=(now()+dt.timedelta(days=days)).isoformat() if days else None
            with sqlite3.connect(DB) as c:c.execute('INSERT INTO licenses(hash,expires) VALUES (?,?)',(digest(key),exp))
            return self.reply(200,{'key':key,'expires':exp})
        if self.path in ('/admin/revoke','/admin/reset'):
            key=data.get('key')
            if not isinstance(key,str) or not 1<=len(key)<=128:return self.reply(400,{'error':'invalid key'})
            statement='UPDATE licenses SET revoked=1 WHERE hash=?' if self.path.endswith('revoke') else 'UPDATE licenses SET device=NULL WHERE hash=?'
            with sqlite3.connect(DB) as c:changed=c.execute(statement,(digest(key),)).rowcount
            return self.reply(200,{'updated':bool(changed)})
        return self.reply(404,{'error':'not found'})
    def log_message(self,*args):pass
if __name__=='__main__':
    port=int(os.environ.get('PORT','8765'))
    print('License demo listening on',port,flush=True)
    ThreadingHTTPServer(('0.0.0.0',port),API).serve_forever()
