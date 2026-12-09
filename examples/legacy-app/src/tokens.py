import hashlib
import ssl

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def fingerprint(data: bytes) -> str:
    # hashlib.sha256 seria melhor  <- comentário, ignorado
    return hashlib.md5(data).hexdigest()


def new_keys():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    ecc = ec.generate_private_key(ec.SECP256R1())
    return priv, ecc


def encrypt(pub, data):
    return pub.encrypt(data, padding.PKCS1v15())


def legacy_cipher(key, iv):
    return Cipher(algorithms.TripleDES(key), modes.CBC(iv))


def call_api(url):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
    return requests.get(url, verify=False)


def check(token, key):
    return jwt.decode(token, key, algorithms=["RS256", "HS256"])
