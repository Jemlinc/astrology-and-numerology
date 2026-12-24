"""Locks and unlocks things with one passcode. Holds no personal information.

  python vault.py key                     write bundle.pub (safe to share) from the PASSCODE secret
  python vault.py seal  <folder>          lock a folder into app.enc, using only bundle.pub
  python vault.py open  <folder>          unlock app.enc into a folder (needs PASSCODE)
  python vault.py page  <in.html> <dir>   lock the readings beside it into a folder (needs PASSCODE)
"""
import base64, hashlib, io, os, sys, tarfile
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
ROUNDS = 1_000_000
b64 = lambda b: base64.b64encode(b).decode()
here = lambda n: os.path.join(HERE, n)


def salt():
    return bytes.fromhex(open(here('salt.txt')).read().strip())


def secrets():
    """The page key and the bundle key both come from the passcode, but neither reveals the other."""
    code = os.environ.get('PASSCODE', '').strip()
    if not code:
        sys.exit('The PASSCODE secret has not been set yet.')
    if len(code) < 12:
        sys.exit('The PASSCODE secret is too short. Use at least 12 characters.')
    raw = hashlib.pbkdf2_hmac('sha256', code.encode(), salt(), ROUNDS, 64)
    return raw[:32], X25519PrivateKey.from_private_bytes(raw[32:])


def shared(secret):
    return HKDF(hashes.SHA256(), 32, None, b'bundle').derive(secret)


def key():
    open(here('bundle.pub'), 'w').write(b64(secrets()[1].public_key().public_bytes_raw()) + '\n')
    print('Wrote bundle.pub')


def seal(folder):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as t:
        for n in sorted(os.listdir(folder)):
            if n.endswith(('.py', '.css', '.json')):
                t.add(os.path.join(folder, n), n)
    pub = X25519PublicKey.from_public_bytes(base64.b64decode(open(here('bundle.pub')).read()))
    one, iv = X25519PrivateKey.generate(), os.urandom(12)
    data = AESGCM(shared(one.exchange(pub))).encrypt(iv, buf.getvalue(), None)
    open(here('app.enc'), 'wb').write(one.public_key().public_bytes_raw() + iv + data)
    print('Wrote app.enc')


def unseal(folder):
    raw = open(here('app.enc'), 'rb').read()
    k = shared(secrets()[1].exchange(X25519PublicKey.from_public_bytes(raw[:32])))
    os.makedirs(folder, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(AESGCM(k).decrypt(raw[32:44], raw[44:], None))) as t:
        t.extractall(folder, filter='data')
    print('Unlocked')


def page(src, out):
    """Locks every reading in the 'days' folder beside src, one file each. The page opens the right one by Sydney's date."""
    k, folder = AESGCM(secrets()[0]), os.path.join(os.path.dirname(os.path.abspath(src)), 'days')
    names = sorted(n[:-5] for n in os.listdir(folder) if n.endswith('.html'))
    if not names:
        sys.exit('No readings to lock.')
    os.makedirs(os.path.join(out, 'days'), exist_ok=True)
    for n in names:
        iv = os.urandom(12)
        data = iv + k.encrypt(iv, open(os.path.join(folder, n + '.html'), 'rb').read(), n.encode())
        open(os.path.join(out, 'days', n + '.bin'), 'wb').write(data)
    html = open(here('lock.html'), encoding='utf-8').read()
    html = html.replace('__SALT__', b64(salt())).replace('__ROUNDS__', str(ROUNDS)).replace('__DAYS__', ','.join(names))
    for n in ('index.html', 'daily_reading.html'):
        open(os.path.join(out, n), 'w', encoding='utf-8').write(html)
    print(f'Locked {len(names)} days')


if __name__ == '__main__':
    {'key': key, 'seal': seal, 'open': unseal, 'page': page}[sys.argv[1]](*sys.argv[2:])
