#!/usr/bin/env python3
import socket, select, re, hashlib, base64, os, json, sys, time, urllib.request

IP = "10.10.10.10"
PCSCF = (IP, 5060)
DOMAIN = "ims.mnc001.mcc001.3gppnetwork.org"
API = "http://%s:8080" % IP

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
    return {"mac_a": out1[:8], "res": out2[8:], "ak": out2[:6]}

def rnd(n=4):
    return os.urandom(n).hex()

def split_values(raw):
    return [v.strip() for v in re.split(r",\s*(?=<|SIP/2\.0)", raw) if v.strip()]

def get_hdrs(msg, name):
    out = []
    for m in re.finditer(r"^%s:\s*(.*)$" % re.escape(name), msg, re.M | re.I):
        out += split_values(m.group(1))
    return out

def get_hdr(msg, name):
    h = get_hdrs(msg, name)
    return h[0] if h else None

def start_line(msg):
    return msg.splitlines()[0]

def sdp(port):
    return "\r\n".join([
        "v=0", "o=- %s 1 IN IP4 %s" % (rnd(3), IP), "s=TP IMS",
        "c=IN IP4 %s" % IP, "t=0 0", "m=audio %d RTP/AVP 0 8" % port,
        "a=rtpmap:0 PCMU/8000", "a=rtpmap:8 PCMA/8000"]) + "\r\n"

def request(method, uri, port, frm, to, callid, cseq, routes, contact, extra=(), body=None):
    lines = ["%s %s SIP/2.0" % (method, uri),
             "Via: SIP/2.0/UDP %s:%d;branch=z9hG4bK%s;rport" % (IP, port, rnd()),
             "Max-Forwards: 70"]
    for r in routes:
        lines.append("Route: " + r)
    lines += ["From: " + frm, "To: " + to, "Call-ID: " + callid,
              "CSeq: %d %s" % (cseq, method)]
    if contact:
        lines.append("Contact: " + contact)
    lines += list(extra)
    if body:
        lines += ["Content-Type: application/sdp", "Content-Length: %d" % len(body)]
    else:
        lines.append("Content-Length: 0")
    return "\r\n".join(lines) + "\r\n\r\n" + (body or "")

def make_response(req, code, reason, to_tag=None, contact=None, body=None):
    lines = ["SIP/2.0 %d %s" % (code, reason)]
    for h in get_hdrs(req, "Via"):
        lines.append("Via: " + h)
    for h in get_hdrs(req, "Record-Route"):
        lines.append("Record-Route: " + h)
    lines.append("From: " + get_hdr(req, "From"))
    to = get_hdr(req, "To")
    if to_tag and "tag=" not in to:
        to += ";tag=" + to_tag
    lines.append("To: " + to)
    lines.append("Call-ID: " + get_hdr(req, "Call-ID"))
    lines.append("CSeq: " + get_hdr(req, "CSeq"))
    if contact:
        lines.append("Contact: " + contact)
    if body:
        lines += ["Content-Type: application/sdp", "Content-Length: %d" % len(body)]
    else:
        lines.append("Content-Length: 0")
    return "\r\n".join(lines) + "\r\n\r\n" + (body or "")

def wait_any(ues, timeout):
    r, _, _ = select.select([u.sock for u in ues], [], [], timeout)
    out = []
    for u in ues:
        if u.sock in r:
            data, _ = u.sock.recvfrom(65535)
            msg = data.decode(errors="replace")
            print("   %-5s <<< %s" % (u.name, start_line(msg)))
            out.append((u, msg))
    return out

class UE:
    def __init__(self, name, imsi, auc_id, number, port):
        self.name, self.imsi, self.auc_id, self.number, self.port = name, imsi, auc_id, number, port
        self.impi = "%s@%s" % (imsi, DOMAIN)
        self.impu = "sip:%s@%s" % (number, DOMAIN)
        self.contact = "<sip:%s@%s:%d>" % (imsi, IP, port)
        self.service_route = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((IP, port))
        self.ki, self.opc, self.amf = self.get_keys()

    def get_keys(self):
        try:
            with urllib.request.urlopen("%s/auc/%s" % (API, self.auc_id), timeout=3) as r:
                d = json.load(r)
            return tuple(bytes.fromhex(d[k]) for k in ("ki", "opc", "amf"))
        except Exception as e:
            print("API PyHSS illisible, valeurs du TP :", e)
            return (bytes.fromhex("5BAD8598D1F631E3ED76F9333B8AA26F"),
                    bytes.fromhex("BA5205DDC6FCA1DF6B83A1CC69859514"),
                    bytes.fromhex("8000"))

    def reg_msg(self, callid, tag, cseq, auth):
        return ("REGISTER sip:%s SIP/2.0\r\n"
                "Via: SIP/2.0/UDP %s:%d;branch=z9hG4bK%s;rport\r\n"
                "Max-Forwards: 70\r\n"
                "From: <%s>;tag=%s\r\n"
                "To: <%s>\r\n"
                "Call-ID: %s\r\n"
                "CSeq: %d REGISTER\r\n"
                "Contact: %s\r\n"
                "Authorization: %s\r\n"
                "Expires: 600\r\n"
                "Supported: path\r\n"
                "Content-Length: 0\r\n\r\n") % (
                    DOMAIN, IP, self.port, rnd(), self.impu, tag, self.impu,
                    callid, cseq, self.contact, auth)

    def final_reply(self):
        while True:
            got = wait_any([self], 8)
            if not got:
                return None, None
            msg = got[0][1]
            code = int(start_line(msg).split()[1])
            if code != 100:
                return code, msg

    def register(self):
        callid, tag = "%s@%s" % (rnd(8), IP), rnd()
        md5 = lambda s: hashlib.md5(s if isinstance(s, bytes) else s.encode()).hexdigest()
        auth1 = ('Digest username="%s",realm="%s",nonce="",uri="sip:%s",'
                 'response="",algorithm=AKAv1-MD5') % (self.impi, DOMAIN, DOMAIN)
        print("[%s] REGISTER (1er)" % self.name)
        self.sock.sendto(self.reg_msg(callid, tag, 1, auth1).encode(), PCSCF)
        code, rep = self.final_reply()
        if code != 401:
            print("   %s : pas de 401 (code %s)" % (self.name, code))
            return False
        hdr = get_hdr(rep, "WWW-Authenticate")
        p = {m.group(1).lower(): (m.group(2) if m.group(2) is not None else m.group(3))
             for m in re.finditer(r'(\w+)=(?:"([^"]*)"|([^,\s]+))', hdr)}
        nonce = p["nonce"]
        raw = base64.b64decode(nonce)
        rand, autn = raw[:16], raw[16:32]
        ak = milenage(self.ki, self.opc, rand, bytes(6), self.amf)["ak"]
        sqn = xor(autn[:6], ak)
        r = milenage(self.ki, self.opc, rand, sqn, autn[6:8])
        print("   MAC-A %s" % ("OK" if r["mac_a"] == autn[8:] else "DIFFERENT"))
        ha1 = md5(self.impi.encode() + b":" + DOMAIN.encode() + b":" + r["res"])
        ha2 = md5("REGISTER:sip:" + DOMAIN)
        extra = ""
        if "qop" in p:
            nc, cnonce = "00000001", rnd()
            resp = md5("%s:%s:%s:%s:auth:%s" % (ha1, nonce, nc, cnonce, ha2))
            extra = ',qop=auth,nc=%s,cnonce="%s"' % (nc, cnonce)
        else:
            resp = md5("%s:%s:%s" % (ha1, nonce, ha2))
        auth2 = ('Digest username="%s",realm="%s",nonce="%s",uri="sip:%s",'
                 'response="%s",algorithm=AKAv1-MD5%s') % (
                     self.impi, DOMAIN, nonce, DOMAIN, resp, extra)
        if "opaque" in p:
            auth2 += ',opaque="%s"' % p["opaque"]
        print("[%s] REGISTER (2e)" % self.name)
        self.sock.sendto(self.reg_msg(callid, tag, 2, auth2).encode(), PCSCF)
        code, rep = self.final_reply()
        if code != 200:
            print("   %s : echec de l'enregistrement (code %s)" % (self.name, code))
            return False
        self.service_route = get_hdrs(rep, "Service-Route")
        print("   %s enregistre ; Service-Route : %s" % (self.name, self.service_route))
        return True

def send(ue, msg):
    print("[%s] >>> %s" % (ue.name, start_line(msg)))
    ue.sock.sendto(msg.encode(), PCSCF)

def main():
    alice = UE("Alice", "001010000010001", "1", "10001", 5090)
    bob = UE("Bob", "001010000010002", "2", "10002", 5092)
    if not (alice.register() and bob.register()):
        sys.exit("ECHEC : enregistrement impossible, voir les logs")
    time.sleep(1)

    callid, atag, btag = "%s@%s" % (rnd(8), IP), rnd(), rnd()
    frm = "<%s>;tag=%s" % (alice.impu, atag)
    to = "<%s>" % bob.impu
    extra = ["P-Preferred-Identity: <%s>" % alice.impu,
             "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS", "Supported: path"]
    print("\n=== Appel Alice (10001) vers Bob (10002) ===")
    send(alice, request("INVITE", bob.impu, alice.port, frm, to, callid, 1,
                        alice.service_route, alice.contact, extra, sdp(20000)))

    invite, final = None, None
    deadline = time.time() + 20
    while time.time() < deadline and final is None:
        for ue, msg in wait_any([alice, bob], 1):
            first = start_line(msg)
            if ue is bob and first.startswith("INVITE") and invite is None:
                invite = msg
                send(bob, make_response(invite, 180, "Ringing", btag))
                time.sleep(1)
                send(bob, make_response(invite, 200, "OK", btag, bob.contact, sdp(20002)))
            elif ue is alice and first.startswith("SIP/2.0"):
                code = int(first.split()[1])
                if code >= 200:
                    final = (code, msg)
    if final is None:
        sys.exit("ECHEC : pas de reponse finale (timeout)")
    code, ok = final
    if code != 200:
        print(ok)
        sys.exit("ECHEC : l'INVITE a recu le code %d" % code)

    routes = list(reversed(get_hdrs(ok, "Record-Route")))
    target = re.search(r"<([^>]+)>", get_hdr(ok, "Contact")).group(1)
    to_tag = get_hdr(ok, "To")
    send(alice, request("ACK", target, alice.port, frm, to_tag, callid, 1, routes, None))
    wait_any([bob], 3)
    print("   ... conversation pendant 3 secondes ...")
    time.sleep(3)
    send(alice, request("BYE", target, alice.port, frm, to_tag, callid, 2, routes, None))
    bye_ok = False
    deadline = time.time() + 10
    while time.time() < deadline and not bye_ok:
        for ue, msg in wait_any([alice, bob], 1):
            first = start_line(msg)
            if ue is bob and first.startswith("BYE"):
                send(bob, make_response(msg, 200, "OK"))
            elif ue is alice and first.startswith("SIP/2.0 200") and "BYE" in get_hdr(msg, "CSeq"):
                bye_ok = True
    print("\nAPPEL REUSSI : INVITE, 180, 200, ACK, BYE" if bye_ok
          else "\nAPPEL ETABLI mais fin de communication non confirmee")

if __name__ == "__main__":
    main()

