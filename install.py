"""Locks and signs RPAVSIM update packages (standard library only, so the PCs need nothing extra).

Lock: SHAKE-256 keystream + HMAC-SHA256 tag (encrypt-then-MAC). The same file always gives the same blob,
so a new version only uploads and downloads the files that changed.
Sign: Ed25519 (RFC 8032). The private key lives only on the Mac (~/.config/rpavsim/signing.key);
the PCs carry only PUBLIC below, so nobody else can make an update they accept.
"""
import hashlib
import hmac

import sys
PACK_KEY = bytes.fromhex(sys.argv[1])
PUBLIC = bytes.fromhex('8c074eb18ee82b20dee3adbadffbb9ee5a8ce7db13062cb75cc949467e1905d3')


# ---------- lock / unlock ----------
def _stream(key, nonce, n):
    return hashlib.shake_256(b'rpavsim-stream' + key + nonce).digest(n)


def lock(plain, key=PACK_KEY):
    nonce = hmac.new(key, b'nonce' + hashlib.sha256(plain).digest(), hashlib.sha256).digest()[:16]
    ks = _stream(key, nonce, len(plain))
    body = (int.from_bytes(plain, 'big') ^ int.from_bytes(ks, 'big')).to_bytes(len(plain), 'big') if plain else b''
    tag = hmac.new(key, b'tag' + nonce + body, hashlib.sha256).digest()
    return b'RPV1' + nonce + tag + body


def unlock(blob, key=PACK_KEY):
    if blob[:4] != b'RPV1' or len(blob) < 52:
        raise ValueError('not an RPAVSIM package')
    nonce, tag, body = blob[4:20], blob[20:52], blob[52:]
    if not hmac.compare_digest(tag, hmac.new(key, b'tag' + nonce + body, hashlib.sha256).digest()):
        raise ValueError('package damaged or changed')
    ks = _stream(key, nonce, len(body))
    return (int.from_bytes(body, 'big') ^ int.from_bytes(ks, 'big')).to_bytes(len(body), 'big') if body else b''


# ---------- Ed25519 (RFC 8032) ----------
_p = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _p - 2, _p) % _p
_I = pow(2, (_p - 1) // 4, _p)


def _H(m):
    return hashlib.sha512(m).digest()


def _add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % _p
    C = 2 * P[3] * Q[3] * _d % _p
    D = 2 * P[2] * Q[2] % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0


def _xrec(y, sign):
    if y >= _p:
        return None
    x2 = (y * y - 1) * pow(_d * y * y + 1, _p - 2, _p)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p:
        x = x * _I % _p
    if (x * x - x2) % _p:
        return None
    return _p - x if (x & 1) != sign else x


_gy = 4 * pow(5, _p - 2, _p) % _p
_gx = _xrec(_gy, 0)
_G = (_gx, _gy, 1, _gx * _gy % _p)


def _enc(P):
    zi = pow(P[2], _p - 2, _p)
    x, y = P[0] * zi % _p, P[1] * zi % _p
    return int.to_bytes(y | ((x & 1) << 255), 32, 'little')


def _dec(s):
    y = int.from_bytes(s, 'little')
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _xrec(y, sign)
    return None if x is None else (x, y, 1, x * y % _p)


def _secret(seed):
    h = _H(seed)
    a = int.from_bytes(h[:32], 'little')
    a = (a & ((1 << 254) - 8)) | (1 << 254)
    return a, h[32:]


def public_key(seed):
    return _enc(_mul(_secret(seed)[0], _G))


def sign(seed, msg):
    a, prefix = _secret(seed)
    A = _enc(_mul(a, _G))
    r = int.from_bytes(_H(prefix + msg), 'little') % _L
    R = _enc(_mul(r, _G))
    k = int.from_bytes(_H(R + A + msg), 'little') % _L
    return R + int.to_bytes((r + k * a) % _L, 32, 'little')


def verify(sig, msg, pub=PUBLIC):
    if len(sig) != 64 or len(pub) != 32:
        return False
    A, R = _dec(pub), _dec(sig[:32])
    s = int.from_bytes(sig[32:], 'little')
    if A is None or R is None or s >= _L:
        return False
    k = int.from_bytes(_H(sig[:32] + pub + msg), 'little') % _L
    return _eq(_mul(s, _G), _add(R, _mul(k, A)))


# ---------- installer (publish.py puts upcrypt above this, without the key; the key comes from the command) ----------
import json
import os
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

RAW = 'https://raw.githubusercontent.com/Gagan2010/rpavsim-updates/main/'
LATEST = 'https://api.github.com/repos/Gagan2010/rpavsim-updates/contents/latest.json'


# Some Windows PCs (office networks, antivirus that checks secure traffic, certificates Windows fetches only
# when asked) make Python's certificate check fail while PowerShell works. Then PowerShell does the download.
_use_ps = [False]


def _ps_get(url, accept, timeout):
    import subprocess
    import tempfile
    fd, out = tempfile.mkstemp()
    os.close(fd)
    env = {**os.environ, 'RPV_URL': url, 'RPV_OUT': out, 'RPV_ACCEPT': accept or ''}
    cmd = ("$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol='Tls12'; "
           "$h=@{'User-Agent'='rpavsim'}; if($env:RPV_ACCEPT){$h['Accept']=$env:RPV_ACCEPT}; "
           "Invoke-WebRequest -UseBasicParsing -Uri $env:RPV_URL -OutFile $env:RPV_OUT -Headers $h")
    try:
        r = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', cmd], env=env, capture_output=True,
                           timeout=timeout + 30, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if r.returncode:
            raise OSError('download failed: ' + r.stderr.decode('utf-8', 'replace').strip()[-200:])
        with open(out, 'rb') as f:
            return f.read()
    finally:
        os.remove(out)


def _fetch(url, accept=None, timeout=120, agent='rpavsim'):
    """urllib first; if the certificate check fails (and only on Windows), PowerShell from then on."""
    import ssl
    if not _use_ps[0]:
        req = urllib.request.Request(url, headers={'User-Agent': agent, **({'Accept': accept} if accept else {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.URLError as e:
            if not (isinstance(getattr(e, 'reason', None), ssl.SSLError) and sys.platform == 'win32'):
                raise
            _use_ps[0] = True
        except ssl.SSLError:
            if sys.platform != 'win32':
                raise
            _use_ps[0] = True
    return _ps_get(url, accept, timeout)


def web(url, accept=None):
    for tries in range(4):
        try:
            return _fetch(url, accept, 120, 'rpavsim-installer')
        except OSError:
            if tries == 3:
                raise
            time.sleep((5, 20, 60)[tries])   # GitHub can take a minute to show files just published


def get(name):
    blob = web(RAW + 'b/' + name)
    if hashlib.sha256(blob).hexdigest() != name:
        raise ValueError('file damaged in download')
    return unlock(blob)


def main():
    app = sys.argv[2]
    top = json.loads(web(LATEST, 'application/vnd.github.raw'))
    v, index = int(top['v']), top['index']
    if not verify(bytes.fromhex(top['sig']), ('rpavsim-update|%d|%s' % (v, index)).encode()):
        sys.exit('The update list did not check out. Nothing installed.')
    try:
        idx = json.loads(get(index))
    except ValueError:
        sys.exit('Wrong key, or the list is damaged. Nothing installed.')
    files = idx['files']
    done = [0]

    def one(item):
        rel, (sha, name) = item
        if '..' in rel.split('/') or rel.startswith('/') or ':' in rel:
            raise ValueError('bad path ' + rel)
        dest = os.path.join(app, *rel.split('/'))
        if os.path.isfile(dest) and hashlib.sha256(open(dest, 'rb').read()).hexdigest() == sha:
            body = None
        else:
            body = get(name)
            if hashlib.sha256(body).hexdigest() != sha:
                raise ValueError('file did not check out: ' + rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest + '.new', 'wb') as f:
                f.write(body)
            os.replace(dest + '.new', dest)
        done[0] += 1
        if done[0] % 20 == 0 or done[0] == len(files):   # whole lines: PowerShell shows them as they come
            print('  %d / %d files' % (done[0], len(files)), flush=True)

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(one, files.items()))
    data = os.path.join(os.environ.get('LOCALAPPDATA', ''), 'RPAVSIM')
    os.makedirs(data, exist_ok=True)
    with open(os.path.join(data, 'update-state.json'), 'w') as f:
        json.dump({'v': v, 'at': 'install'}, f)
    print('RPAVSIM version %d installed.' % v)


main()
