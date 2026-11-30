"""Split a recorder's salt secret among trustees, and get it back from enough of them (docs/salt-recovery.md).

Written separately from recorders/js/shamir.mjs (no tables here: GF(2^8) is multiplied bit by bit) and held to
the same vector, salt_recovery in spec-vectors.json. The share text, the secret id and the field are frozen:

    share       riskrouter-share|1|<secret_id>|<threshold>|<x>|<y, hex>|<check>
    secret_id   first 16 hex of SHA-256(UTF-8("riskrouter-share-secret|1|") || secret)
    check       first 8 hex of SHA-256 of the share's text before "|<check>"
    field       GF(2^8), polynomial 0x11b

    python -m riskrouter_recorder.shamir split -k 3 -n 5        the secret from RISKROUTER_SALT_SECRET
    python -m riskrouter_recorder.shamir combine a.txt b.txt c.txt
"""
import hashlib
import os
import re
import secrets
import sys

from . import derive_salt

__all__ = ["split", "combine", "parse_share", "secret_id", "derive_salt", "SHARE_FORMAT"]

SHARE_FORMAT = "riskrouter-share|1"
_SHARE = re.compile(r"^riskrouter-share\|1\|([0-9a-f]{16})\|(\d{1,3})\|(\d{1,3})\|((?:[0-9a-f]{2}){16,64})\|([0-9a-f]{8})\Z")


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r


def _inv(a):
    if a == 0:
        raise ZeroDivisionError("no inverse of 0")
    r, e = 1, 254          # a^254 = a^-1 in GF(2^8)
    while e:
        if e & 1:
            r = _mul(r, a)
        a = _mul(a, a)
        e >>= 1
    return r


def secret_id(secret):
    return hashlib.sha256(b"riskrouter-share-secret|1|" + bytes(secret)).hexdigest()[:16]


def _check(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]


def split(secret, threshold, n, random=secrets.token_bytes):
    secret = bytes(secret)
    if not (2 <= threshold <= n <= 255):
        raise ValueError("need 2 <= threshold <= n <= 255")
    if not 16 <= len(secret) <= 64:
        raise ValueError("the secret is 16 to 64 bytes")
    coeffs = [[b] + list(random(threshold - 1)) for b in secret]
    sid, out = secret_id(secret), []
    for x in range(1, n + 1):
        y = bytearray()
        for c in coeffs:
            acc, xp = 0, 1
            for a in c:                 # sum a_d x^d
                acc ^= _mul(a, xp)
                xp = _mul(xp, x)
            y.append(acc)
        body = "%s|%s|%d|%d|%s" % (SHARE_FORMAT, sid, threshold, x, bytes(y).hex())
        out.append(body + "|" + _check(body))
    return out


def parse_share(text):
    t = str(text).strip()
    m = _SHARE.match(t)
    if not m:
        raise ValueError("not a riskrouter-share|1 share")
    if _check(t[:t.rindex("|")]) != m.group(5):
        raise ValueError("the share is damaged or mistyped: its check does not match")
    threshold, x = int(m.group(2)), int(m.group(3))
    if threshold < 2 or not 1 <= x <= 255:
        raise ValueError("the share is malformed")
    return {"secret_id": m.group(1), "threshold": threshold, "x": x, "y": bytes.fromhex(m.group(4))}


def combine(texts):
    shares = [parse_share(t) for t in texts]
    if not shares:
        raise ValueError("no share given")
    first = shares[0]
    if any(s["secret_id"] != first["secret_id"] for s in shares):
        raise ValueError("the shares belong to different secrets")
    if any(s["threshold"] != first["threshold"] or len(s["y"]) != len(first["y"]) for s in shares):
        raise ValueError("the shares disagree on the threshold or the length")
    if len({s["x"] for s in shares}) != len(shares):
        raise ValueError("the same share was given twice")
    if len(shares) < first["threshold"]:
        raise ValueError("%d shares are needed, %d given" % (first["threshold"], len(shares)))
    use = shares[:first["threshold"]]
    out = bytearray()
    for b in range(len(first["y"])):
        acc = 0
        for i, si in enumerate(use):
            num = den = 1
            for j, sj in enumerate(use):
                if i != j:
                    num = _mul(num, sj["x"])
                    den = _mul(den, sj["x"] ^ si["x"])
            acc ^= _mul(si["y"][b], _mul(num, _inv(den)))
        out.append(acc)
    if secret_id(out) != first["secret_id"]:
        raise ValueError("the shares do not give back the secret they name: one is from another split, or altered")
    return bytes(out)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if argv[:1] == ["split"]:
            secret = os.environ.get("RISKROUTER_SALT_SECRET", "")
            if not re.match(r"^(?:[0-9a-f]{2}){16,64}\Z", secret):
                raise ValueError("set RISKROUTER_SALT_SECRET (16 to 64 bytes, lowercase hex)")
            k, n = int(argv[argv.index("-k") + 1]), int(argv[argv.index("-n") + 1])
            for s in split(bytes.fromhex(secret), k, n):
                print(s)
        elif argv[:1] == ["combine"] and len(argv) > 1:
            texts = []
            for path in argv[1:]:
                with open(path, "r", encoding="utf-8") as fh:
                    texts.append(fh.read())
            print(combine(texts).hex())
        else:
            print("usage: python -m riskrouter_recorder.shamir split -k K -n N | combine <share>...", file=sys.stderr)
            return 2
    except (ValueError, IndexError) as e:
        print("FAIL  %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
