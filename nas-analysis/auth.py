"""Single-admin password authentication; no database write privileges required."""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from http.cookies import SimpleCookie
from pathlib import Path

class Auth:
    def __init__(self, path=None):
        self.path=Path(path or os.getenv('AUTH_FILE','/auth/account.json'))
        self.lock=threading.RLock()
        self.sessions={}
        self.failures=[]

    def configured(self):
        return self.path.exists()

    def account(self):
        return json.loads(self.path.read_text())

    def check(self,password):
        a=self.account()
        actual=hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(a['salt']),600000).hex()
        return hmac.compare_digest(actual,a['hash'])

    def save(self,password):
        if not isinstance(password,str) or not 10<=len(password)<=256:
            raise ValueError('密码长度须为 10–256 个字符')
        salt=secrets.token_hex(32)
        a={'username':'admin','salt':salt,'hash':hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),600000).hex()}
        self.path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        tmp=self.path.with_suffix('.tmp')
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
        with os.fdopen(fd,'w') as f:
            json.dump(a,f);f.flush();os.fsync(f.fileno())
        os.replace(tmp,self.path)
        self.sessions.clear()

    def sid(self,headers):
        try:
            c=SimpleCookie();c.load(headers.get('Cookie',''))
            return c['fsd_session'].value if 'fsd_session' in c else ''
        except Exception: return ''

    def valid(self,headers):
        with self.lock:
            now=time.time()
            self.sessions={k:v for k,v in self.sessions.items() if v>now}
            return self.sid(headers) in self.sessions

    def cookie(self,sid='',age=0):
        secure='; Secure' if os.getenv('AUTH_COOKIE_SECURE','true')=='true' else ''
        return f'fsd_session={sid}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict'+secure

    def action(self,path,data,headers,bootstrap):
        with self.lock:
            if path=='logout':
                self.sessions.pop(self.sid(headers),None)
                return 200,{'ok':True},self.cookie()
            if path not in ('setup','login','password'): return 404,{'error':'not_found'},None
            now=time.time();self.failures=[t for t in self.failures if now-t<60]
            if len(self.failures)>=5: return 429,{'error':'尝试过于频繁，请一分钟后再试'},None
            self.failures.append(now)
            password=data.get('password','')
            if not isinstance(password,str) or len(password)>256: return 400,{'error':'密码格式无效'},None
            if path=='setup':
                if self.configured(): return 409,{'error':'账号已设置，请登录'},None
                supplied=data.get('token','')
                if not isinstance(supplied,str) or not hmac.compare_digest(supplied.encode(),bootstrap().encode()):
                    return 401,{'error':'首次设置令牌不正确'},None
                self.save(password)
            else:
                if not self.configured(): return 409,{'error':'请先设置密码'},None
                if path=='password' and not self.valid(headers): return 401,{'error':'请重新登录'},None
                if data.get('username','admin')!='admin' or not self.check(password):
                    return 401,{'error':'账号或密码不正确'},None
                if path=='password': self.save(data.get('new_password',''))
            self.failures.clear()
            sid=secrets.token_urlsafe(32)
            # Bound memory even if credentials are used to create many sessions.
            if len(self.sessions)>=32: self.sessions.pop(next(iter(self.sessions)))
            self.sessions[sid]=now+43200
            return 200,{'ok':True,'username':'admin'},self.cookie(sid,43200)
