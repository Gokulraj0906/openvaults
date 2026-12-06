"""Raw HTTP probe: h.py METHOD URL [--token T] [--body JSON] [--cacert F] [--cert F --key F] [--tls12] [--hdr]
Prints: STATUS <code>\n<body>   (with --hdr also prints response headers)."""
import argparse, ssl, sys, urllib.request, urllib.error

p = argparse.ArgumentParser()
p.add_argument("method"); p.add_argument("url")
p.add_argument("--token"); p.add_argument("--body"); p.add_argument("--cacert")
p.add_argument("--cert"); p.add_argument("--key"); p.add_argument("--tls12", action="store_true")
p.add_argument("--hdr", action="store_true"); p.add_argument("--raw-body-size", type=int)
a = p.parse_args()

ctx = None
if a.url.startswith("https"):
    ctx = ssl.create_default_context(cafile=a.cacert)
    if a.tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    if a.cert:
        ctx.load_cert_chain(a.cert, a.key)
data = None
if a.raw_body_size:
    data = b'{"data":{"x":"' + b"a" * a.raw_body_size + b'"}}'
elif a.body is not None:
    data = a.body.encode()
req = urllib.request.Request(a.url, data=data, method=a.method)
req.add_header("Content-Type", "application/json")
if a.token:
    req.add_header("Authorization", "Bearer " + a.token)
try:
    r = urllib.request.urlopen(req, context=ctx, timeout=15)
    code, body, hdrs = r.status, r.read().decode(errors="replace"), r.headers
except urllib.error.HTTPError as e:
    code, body, hdrs = e.code, e.read().decode(errors="replace"), e.headers
except Exception as e:  # TLS / connection failures
    print("STATUS ERR"); print(type(e).__name__, e); sys.exit(0)
print("STATUS", code)
if a.hdr:
    for k, v in hdrs.items():
        print(f"H {k}: {v}")
print(body)
