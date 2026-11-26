#!/usr/bin/env python3
import socket, re, hashlib, base64, os, json, sys, urllib.request

IP, PORT = "10.10.10.10", 5090
PCSCF = ("10.10.10.10", 5060)
DOMAIN = "ims.mnc001.mcc001.3gppnetwork.org"
IMSI = sys.argv[1] if len(sys.argv) > 1 else "001010000010001"
AUC_ID = sys.argv[2] if len(sys.argv) > 2 else "1"
IMPI = f"{IMSI}@{DOMAIN}"
IMPU = f"sip:{IMPI}"

# ---------- AES et Milenage ----------
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    def aes(key, block):
        e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return e.update(block) + e.finalize()
except ImportError:
    from Crypto.Cipher import AES
    def aes(key, block):
        return AES.new(key, AES.MODE_ECB).encrypt(block)

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def rot(data, bits):
    n = int.from_bytes(data, "big")
    n = ((n << bits) | (n >> (128 - bits))) & ((1 << 128) - 1)
    return n.to_bytes(16, "big")

def const(last):
    return bytes(15) + bytes([last])

def milenage(k, opc, rand, sqn, amf):
    temp = aes(k, xor(rand, opc))
    in1 = sqn + amf + sqn + amf
    out1 = xor(aes(k, xor(xor(temp, rot(xor(in1, opc), 64)), const(0))), opc)
    out2 = xor(aes(k, xor(rot(xor(temp, opc), 0), const(1))), opc)
    out3 = xor(aes(k, xor(rot(xor(temp, opc), 32), const(2))), opc)
    out4 = xor(aes(k, xor(rot(xor(temp, opc), 64), const(4))), opc)
    return {"mac_a": out1[:8], "res": out2[8:], "ak": out2[:6], "ck": out3, "ik": out4}

# ---------- Secrets de l'abonné, lus dans PyHSS ----------
def get_auc():
    try:
        with urllib.request.urlopen(f"http://{IP}:8080/auc/{AUC_ID}", timeout=3) as r:
            d = json.load(r)
        return d["ki"], d["opc"], d["amf"]
    except Exception as e:
        print("API PyHSS illisible, valeurs par défaut du TP :", e)
        return "5BAD8598D1F631E3ED76F9333B8AA26F", "BA5205DDC6FCA1DF6B83A1CC69859514", "8000"

KI, OPC, AMF = (bytes.fromhex(x) for x in get_auc())

# ---------- SIP ----------
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((IP, PORT))
sock.settimeout(5)
CALLID = os.urandom(8).hex() + "@" + IP
TAG = os.urandom(4).hex()

def register(cseq, auth):
    branch = "z9hG4bK" + os.urandom(4).hex()
    return (f"REGISTER sip:{DOMAIN} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {IP}:{PORT};branch={branch};rport\r\n"
            f"Max-Forwards: 70\r\n"
            f"From: <{IMPU}>;tag={TAG}\r\n"
            f"To: <{IMPU}>\r\n"
            f"Call-ID: {CALLID}\r\n"
            f"CSeq: {cseq} REGISTER\r\n"
            f"Contact: <sip:{IMSI}@{IP}:{PORT}>\r\n"
            f"Authorization: {auth}\r\n"
            f"Expires: 600\r\n"
            f"Supported: path\r\n"
            f"Content-Length: 0\r\n\r\n")

def envoyer(msg):
    sock.sendto(msg.encode(), PCSCF)
    while True:
        data, _ = sock.recvfrom(65535)
        rep = data.decode(errors="replace")
        code = int(rep.split()[1])
        print("<<<", rep.splitlines()[0])
        if code != 100:
            return code, rep

# ---------- 1er REGISTER : on déclenche le défi ----------
auth1 = (f'Digest username="{IMPI}",realm="{DOMAIN}",nonce="",'
         f'uri="sip:{DOMAIN}",response="",algorithm=AKAv1-MD5')
code, rep = envoyer(register(1, auth1))
if code != 401:
    print(rep)
    sys.exit("Pas de 401 : voir les logs du S-CSCF")

# ---------- Lecture du défi ----------
hdr = re.search(r"^WWW-Authenticate:\s*(.*)$", rep, re.M | re.I).group(1)
p = {m.group(1).lower(): (m.group(2) if m.group(2) is not None else m.group(3))
     for m in re.finditer(r'(\w+)=(?:"([^"]*)"|([^,\s]+))', hdr)}
nonce = p["nonce"]
raw = base64.b64decode(nonce)
rand, autn = raw[:16], raw[16:32]

# ---------- Calcul de la réponse AKA (rôle de la SIM) ----------
ak = milenage(KI, OPC, rand, bytes(6), AMF)["ak"]
sqn = xor(autn[:6], ak)
r = milenage(KI, OPC, rand, sqn, autn[6:8])
print("MAC-A reçu   :", autn[8:].hex())
print("MAC-A calculé:", r["mac_a"].hex(), "OK" if r["mac_a"] == autn[8:] else "DIFFERENT")
print("RES          :", r["res"].hex())

# ---------- Réponse Digest-AKA ----------
md5 = lambda s: hashlib.md5(s if isinstance(s, bytes) else s.encode()).hexdigest()
ha1 = md5(IMPI.encode() + b":" + DOMAIN.encode() + b":" + r["res"])
ha2 = md5(f"REGISTER:sip:{DOMAIN}")
extra = ""
if "qop" in p:
    nc, cnonce = "00000001", os.urandom(4).hex()
    resp = md5(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")
    extra = f',qop=auth,nc={nc},cnonce="{cnonce}"'
else:
    resp = md5(f"{ha1}:{nonce}:{ha2}")
auth2 = (f'Digest username="{IMPI}",realm="{DOMAIN}",nonce="{nonce}",'
         f'uri="sip:{DOMAIN}",response="{resp}",algorithm=AKAv1-MD5{extra}')
if "opaque" in p:
    auth2 += f',opaque="{p["opaque"]}"'

# ---------- 2e REGISTER ----------
code, rep = envoyer(register(2, auth2))
print("\n" + rep)
print("ENREGISTREMENT REUSSI" if code == 200 else f"ECHEC : code {code}")
