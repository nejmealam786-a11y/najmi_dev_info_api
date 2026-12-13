import base64
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import binascii
import requests
from flask import Flask, jsonify, request
import threading
import time

from data_pb2 import AccountPersonalShowInfo
from google.protobuf.descriptor import FieldDescriptor
import uid_generator_pb2
import GetWishListItems_pb2

# ============================================================
#              DEVELOPER CREDENTIALS (encoded)
# ============================================================
_DEV_NAME_B64 = "REVWRUxPUEVSIC0gTkFKTUkgRkYgRVhQRVJJTUVOVA=="
_DEV_TG_B64   = "VEcgVVNFUk5BTUU6IEBOQUpNSV9BRE1JTg=="

DEVELOPER_INFO = {
    "developer": base64.b64decode(_DEV_NAME_B64).decode('utf-8'),
    "telegram":  base64.b64decode(_DEV_TG_B64).decode('utf-8')
}
print(f"[{DEVELOPER_INFO['developer']} | {DEVELOPER_INFO['telegram']}]")

app = Flask(__name__)

# ============================================================
#                    GLOBAL CONFIG
# ============================================================
LOGIN_URL       = "https://loginbp.ppmainecoonghj.com"
RELEASE_VERSION = "OB55"
USER_AGENT      = "Dalvik/2.1.0 (Linux; U; Android 14; CPH2095 Build/RKQ1.211119.001)"
MAIN_KEY        = b'Yg&tc%DEuh6%Zc^8'
MAIN_IV         = b'6oyZDr22E3ychjM%'

JWT_API_URL = "https://najmijwttokengenv1.vercel.app/token"
TOKEN_TTL   = 180   # 3 minutes

# ============================================================
#           PER-SERVER GUEST CREDENTIALS
# ============================================================
SERVER_CREDENTIALS = {
    "IND": {"guest_uid": "8511818281",
            "guest_password": "AE636A1881E37D00BA5254FA6FD22CE94565362915F68F8DF2EED4DB21472819"},
    "BR":  {"guest_uid": "8388139122",
            "guest_password": "GoharBR-TCjGleaFyFKtJym8"},
    "US":  {"guest_uid": "7949920781",
            "guest_password": "9E6B0D1620CF285C79D9704F9CD6B11D424530386557F1CFB0A5390DE93A3016"},
    "SAC": {"guest_uid": "8388139712",
            "guest_password": "GoharSAC-e2CKpSrYuaNcZuV"},
    "BD":  {"guest_uid": "7742406516",
            "guest_password": "507D3250C779A4E73A74B66998E99DD4ED95A6133A07151FC0411A225C405ADD"},
    "ID":  {"guest_uid": "8388138815",
            "guest_password": "GoharID-ZwdKnjbEdsYzo8Ed"},
    "PK":  {"guest_uid": "8388137379",
            "guest_password": "GoharPK-F4AwhMIuyqqH11ul"},
    "VN":  {"guest_uid": "8388140068",
            "guest_password": "GoharVN-Ph9A99Vruy9Pq58N"},
    "ME":  {"guest_uid": "8388143468",
            "guest_password": "GoharME-0RWzFilHLvXLvjk3"},
    "TH":  {"guest_uid": "8388140452",
            "guest_password": "GoharTH-SAHeUeNLHEuVwZZk"},
}
SERVER_CREDENTIALS["default"] = SERVER_CREDENTIALS["IND"]

ALL_REGIONS = ["IND", "BR", "US", "SAC", "BD", "ID", "PK", "VN", "ME", "TH"]

# Token cache
jwt_tokens = {}
jwt_expiry = {}
jwt_lock   = threading.Lock()

# UID -> region cache (fast repeat lookups)
uid_region_cache = {}

print(f"[CONFIG] Login URL : {LOGIN_URL}")
print(f"[CONFIG] Release   : {RELEASE_VERSION}")
print(f"[CONFIG] JWT API   : {JWT_API_URL}")
print(f"[CONFIG] Regions   : {ALL_REGIONS}")


# ============================================================
#                PROTOBUF -> DICT CONVERTER
# ============================================================
def proto_to_dict(message):
    result = {}
    for field in getattr(message.DESCRIPTOR, 'fields', []):
        value = getattr(message, field.name)
        val_type = type(value).__name__

        if 'MapContainer' in val_type:
            map_result = {}
            for k, v in value.items():
                if hasattr(v, 'DESCRIPTOR'):
                    map_result[k] = proto_to_dict(v)
                elif isinstance(v, bytes):
                    map_result[k] = binascii.hexlify(v).decode('utf-8')
                else:
                    map_result[k] = v
            result[field.name] = map_result

        elif 'Repeated' in val_type:
            list_result = []
            for item in value:
                if hasattr(item, 'DESCRIPTOR'):
                    list_result.append(proto_to_dict(item))
                elif isinstance(item, bytes):
                    list_result.append(binascii.hexlify(item).decode('utf-8'))
                else:
                    list_result.append(item)
            result[field.name] = list_result

        elif hasattr(value, 'DESCRIPTOR'):
            result[field.name] = proto_to_dict(value)

        elif getattr(field, 'type', None) == 14:   # enum
            try:
                result[field.name] = field.enum_type.values_by_number[value].name
            except Exception:
                result[field.name] = value

        elif isinstance(value, bytes):
            result[field.name] = binascii.hexlify(value).decode('utf-8') if value else ""

        else:
            result[field.name] = value

    return result


# ============================================================
#                    JWT TOKEN HANDLING
# ============================================================
def extract_token_from_response(data):
    """Try every possible key the JWT API might return."""
    if not isinstance(data, dict):
        return None

    # nested common patterns
    for container_key in ("data", "result", "response"):
        sub = data.get(container_key)
        if isinstance(sub, dict):
            for key in ("token", "access_token", "jwt_token", "jwt"):
                if sub.get(key):
                    return sub[key]

    for key in ("token", "access_token", "jwt_token", "jwt", "auth_token"):
        if data.get(key):
            return data[key]

    return None


def _try_jwt_request(cred, region):
    """
    Try multiple param naming conventions because JWT API spec may vary.
    Logs each attempt so we can debug from console.
    """
    param_variants = [
        {"uid": cred["guest_uid"], "password": cred["guest_password"]},
        {"guest_uid": cred["guest_uid"], "guest_password": cred["guest_password"]},
        {"account_id": cred["guest_uid"], "password": cred["guest_password"]},
        {"uid": cred["guest_uid"], "pass": cred["guest_password"]},
        {"uid": cred["guest_uid"], "password": cred["guest_password"], "region": region},
        {"guest_uid": cred["guest_uid"], "guest_password": cred["guest_password"], "region": region},
        {"uid": cred["guest_uid"], "password": cred["guest_password"], "region": region, "login_url": LOGIN_URL},
    ]

    json_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "application/json",
    }

    for params in param_variants:
        try:
            r = requests.get(JWT_API_URL, params=params, headers=json_headers, timeout=15)
            print(f"[JWT] {region} {list(params.keys())} -> HTTP {r.status_code}")

            if r.status_code == 200:
                try:
                    data  = r.json()
                    token = extract_token_from_response(data)
                    if token:
                        print(f"[JWT] ✅ {region} token via {list(params.keys())}")
                        return token
                    print(f"[JWT] 200 but no token: {str(data)[:200]}")
                except ValueError:
                    text = r.text.strip()
                    if text and 20 < len(text) < 5000 and not text.startswith(("<!", "{", "[")):
                        print(f"[JWT] ✅ {region} token via plain text")
                        return text
                    print(f"[JWT] 200 unusable body: {text[:120]}")
            else:
                print(f"[JWT] {region}    body: {r.text[:200]}")

        except Exception as e:
            print(f"[JWT] {region} {list(params.keys())} EXC: {e}")

    return None


def ensure_jwt_token_sync(region, force=False):
    """Generate/fetch JWT using region's guest credentials."""
    global jwt_tokens, jwt_expiry
    now = time.time()

    if not force and region in jwt_tokens and now < jwt_expiry.get(region, 0):
        return jwt_tokens[region]

    with jwt_lock:
        if not force and region in jwt_tokens and now < jwt_expiry.get(region, 0):
            return jwt_tokens[region]

        cred = SERVER_CREDENTIALS.get(region, SERVER_CREDENTIALS["default"])
        print(f"[JWT] Fetching token for {region} (uid={cred['guest_uid']})...")

        token = _try_jwt_request(cred, region)

        if token:
            jwt_tokens[region] = token
            jwt_expiry[region] = now + TOKEN_TTL
            print(f"[JWT] Stored {region}: {token[:40]}...")
        else:
            print(f"[JWT] ❌ FAILED token for {region}")
            jwt_tokens.pop(region, None)
            jwt_expiry.pop(region, None)

    return jwt_tokens.get(region)


# ============================================================
#                    ENDPOINT HELPERS
# ============================================================
def get_api_endpoints(region):
    """Return list of endpoints to try for this region (priority order)."""
    endpoints_map = {
        "IND": ["https://client.ind.freefiremobile.com/GetPlayerPersonalShow"],
        "BR":  ["https://client.us.freefiremobile.com/GetPlayerPersonalShow"],
        "US":  ["https://client.us.freefiremobile.com/GetPlayerPersonalShow"],
        "SAC": ["https://client.us.freefiremobile.com/GetPlayerPersonalShow"],
        "BD":  ["https://clientbp.ggblueshark.com/GetPlayerPersonalShow",
                "https://client.us.freefiremobile.com/GetPlayerPersonalShow"],
        "ID":  ["https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
                "https://client.us.freefiremobile.com/GetPlayerPersonalShow"],
        "PK":  ["https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
                "https://clientbp.ggblueshark.com/GetPlayerPersonalShow"],
        "VN":  ["https://clientbp.ggpolarbear.com/GetPlayerPersonalShow"],
        "ME":  ["https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
                "https://client.ind.freefiremobile.com/GetPlayerPersonalShow"],
        "TH":  ["https://clientbp.ggpolarbear.com/GetPlayerPersonalShow"],
    }
    return endpoints_map.get(
        region, ["https://client.ind.freefiremobile.com/GetPlayerPersonalShow"]
    )


def get_game_headers(region, token_override=None):
    """Free Fire game API headers."""
    token = token_override or ensure_jwt_token_sync(region)
    headers = {
        'User-Agent':      USER_AGENT,
        'Connection':      "Keep-Alive",
        'Accept-Encoding': "gzip",
        'Content-Type':    "application/octet-stream",
        'X-Unity-Version': "2018.4.11f1",
        'X-GA':            "v1 1",
        'ReleaseVersion':  RELEASE_VERSION,
    }
    if token:
        headers['Authorization'] = f'Bearer {token}'
    return headers


def encrypt_aes(hex_data, key=None, iv=None):
    key = key if key is not None else MAIN_KEY
    iv  = iv  if iv  is not None else MAIN_IV
    if isinstance(key, str): key = key.encode()
    if isinstance(iv,  str): iv  = iv.encode()
    key = key[:16]
    iv  = iv[:16]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_data = pad(bytes.fromhex(hex_data), AES.block_size)
    return binascii.hexlify(cipher.encrypt(padded_data)).decode()


# ============================================================
#                    GAME API CALLS
# ============================================================
def _post_game(endpoint, encrypted_hex, region):
    """POST to a specific endpoint. On 401 → refresh token once and retry."""
    token = ensure_jwt_token_sync(region)
    if not token:
        raise Exception(f"JWT token unavailable for region {region}")

    headers = get_game_headers(region, token_override=token)
    data = bytes.fromhex(encrypted_hex)

    r = requests.post(endpoint, headers=headers, data=data, timeout=10)

    if r.status_code == 401:
        print(f"[API] 401 for {region} @ {endpoint} → refreshing token...")
        with jwt_lock:
            jwt_tokens.pop(region, None)
            jwt_expiry.pop(region, None)
        token = ensure_jwt_token_sync(region, force=True)
        if not token:
            raise Exception(f"Token refresh failed for {region}")
        headers = get_game_headers(region, token_override=token)
        r = requests.post(endpoint, headers=headers, data=data, timeout=10)

    r.raise_for_status()
    return r.content.hex()


def is_valid_account_info(result):
    """Return True if proto parse actually returned meaningful data."""
    if not isinstance(result, dict) or not result:
        return False
    meaningful = sum(1 for v in result.values()
                     if v not in (None, "", [], {}, 0, False))
    return meaningful >= 2


def try_single_region(uid_int, region, custom_key=None, custom_iv=None):
    """Try all endpoints for a region. Returns parsed dict or None."""
    endpoints  = get_api_endpoints(region)
    last_error = None

    msg = uid_generator_pb2.uid_generator()
    msg.saturn_ = uid_int
    msg.garena  = 1
    hex_data = binascii.hexlify(msg.SerializeToString()).decode()
    encrypted_hex = encrypt_aes(hex_data, custom_key, custom_iv)

    for endpoint in endpoints:
        try:
            print(f"[TRY] region={region} → {endpoint.split('//')[1].split('/')[0]}")
            resp_hex = _post_game(endpoint, encrypted_hex, region)

            if not resp_hex:
                last_error = Exception("empty response")
                continue

            parsed = AccountPersonalShowInfo()
            parsed.ParseFromString(bytes.fromhex(resp_hex))
            result = proto_to_dict(parsed)

            if is_valid_account_info(result):
                print(f"[TRY] ✅ {region} SUCCESS")
                return result
            else:
                print(f"[TRY] ⚠ {region} empty/invalid payload")
                last_error = Exception("invalid payload")

        except Exception as e:
            print(f"[TRY] ❌ {region} @ {endpoint.split('//')[1].split('/')[0]}: {e}")
            last_error = e

    if last_error:
        raise last_error
    return None


def apis_multi_region(uid_int, preferred_region,
                      custom_key=None, custom_iv=None, strict=False):
    """
    Try preferred region first, then all other regions until one works.
    Returns (result_dict, region_used) or raises Exception.
    """
    region_order = []

    if preferred_region and preferred_region in ALL_REGIONS:
        region_order.append(preferred_region)

    cached = uid_region_cache.get(uid_int)
    if cached and cached not in region_order:
        region_order.append(cached)

    if not strict:
        for r in ALL_REGIONS:
            if r not in region_order:
                region_order.append(r)

    if not region_order:
        raise Exception("No region to try")

    errors = []
    for try_region in region_order:
        try:
            result = try_single_region(uid_int, try_region, custom_key, custom_iv)
            if result is not None:
                uid_region_cache[uid_int] = try_region
                return result, try_region
        except Exception as e:
            errors.append(f"{try_region}: {str(e)[:120]}")

    raise Exception("All regions failed → " + " | ".join(errors))


# ============================================================
#                       ROUTES
# ============================================================
@app.route('/', methods=['GET'])
def home():
    html_content = f"""
    <!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>FF Player Info</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;500;700&family=JetBrains+Mono:wght@400;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <style>
        :root {{ --accent:#00FF94; --bg-dark:#0f172a; --glass:rgba(255,255,255,.05); --glass-border:rgba(255,255,255,.1); }}
        * {{ margin:0; padding:0; box-sizing:border-box; }}
        body {{ font-family:'Outfit',sans-serif; background-color:var(--bg-dark);
            background-image:radial-gradient(at 0% 0%,hsla(253,16%,7%,1) 0,transparent 50%),
                radial-gradient(at 50% 0%,hsla(225,39%,30%,1) 0,transparent 50%),
                radial-gradient(at 100% 0%,hsla(339,49%,30%,1) 0,transparent 50%);
            color:#fff; height:100vh; display:flex; flex-direction:column;
            justify-content:center; align-items:center; overflow:hidden; }}
        .bg-animation {{ position:absolute; top:0; left:0; width:100%; height:100%; z-index:-1;
            background-size:40px 40px;
            background-image:linear-gradient(to right,rgba(255,255,255,.02) 1px,transparent 1px),
                linear-gradient(to bottom,rgba(255,255,255,.02) 1px,transparent 1px); }}
        .container {{ position:relative; background:var(--glass); backdrop-filter:blur(16px);
            -webkit-backdrop-filter:blur(16px); border:1px solid var(--glass-border);
            padding:3rem 2rem; border-radius:24px; text-align:center;
            box-shadow:0 25px 50px -12px rgba(0,0,0,.5); max-width:600px; width:90%;
            animation:float 6s ease-in-out infinite; }}
        h1 {{ font-size:2.5rem; font-weight:700; margin-bottom:.5rem;
            background:linear-gradient(to right,#fff,#cbd5e1); -webkit-background-clip:text;
            -webkit-text-fill-color:transparent; letter-spacing:-1px;
            text-shadow:0 0 20px rgba(255,255,255,.1); }}
        .badge {{ display:inline-flex; align-items:center; gap:8px;
            background:rgba(0,255,148,.1); border:1px solid rgba(0,255,148,.2);
            color:var(--accent); padding:8px 16px; border-radius:100px;
            font-size:.9rem; font-weight:500; font-family:'JetBrains Mono',monospace;
            margin-bottom:2rem; box-shadow:0 0 15px rgba(0,255,148,.1); }}
        .dot {{ width:8px; height:8px; background:var(--accent); border-radius:50%; animation:pulse 2s infinite; }}
        .code-box {{ background:rgba(0,0,0,.3); border:1px solid var(--glass-border);
            border-radius:12px; padding:1.5rem; margin:0 auto 1rem auto;
            font-family:'JetBrains Mono',monospace; font-size:.9rem; color:#a5b4fc;
            word-break:break-all; cursor:pointer; transition:all .3s ease; }}
        .code-box:last-of-type {{ margin-bottom:2.5rem; }}
        .code-box:hover {{ border-color:rgba(255,255,255,.3); transform:translateY(-2px); }}
        .footer-links {{ display:flex; flex-direction:column; gap:12px; margin-top:1rem; }}
        .btn {{ text-decoration:none; padding:12px 20px; border-radius:12px;
            font-weight:500; transition:all .3s ease; display:flex;
            align-items:center; justify-content:center; gap:10px; }}
        .btn-credit {{ background:rgba(255,255,255,.03); border:1px solid var(--glass-border); color:#e2e8f0; }}
        .btn-credit:hover {{ background:rgba(255,255,255,.1); border-color:#e2e8f0; }}
        .btn-power {{ background:linear-gradient(45deg,#4f46e5,#06b6d4); color:#fff;
            box-shadow:0 10px 20px -10px rgba(79,70,229,.5); }}
        .btn-power:hover {{ filter:brightness(1.1); transform:scale(1.02);
            box-shadow:0 15px 30px -10px rgba(79,70,229,.6); }}
        @keyframes pulse {{ 0%{{transform:scale(.95);box-shadow:0 0 0 0 rgba(0,255,148,.7);}}
            70%{{transform:scale(1);box-shadow:0 0 0 10px rgba(0,255,148,0);}}
            100%{{transform:scale(.95);box-shadow:0 0 0 0 rgba(0,255,148,0);}} }}
        @keyframes float {{ 0%{{transform:translateY(0);}}50%{{transform:translateY(-10px);}}100%{{transform:translateY(0);}} }}
    </style></head><body>
    <div class="bg-animation"></div>
    <div class="container">
        <h1>Free Fire<br>Player Info API</h1>
        <div class="badge"><div class="dot"></div>API IS RUNNING</div>
        <div class="code-box" onclick="copyText('/info?uid={{uid}}')">/info?uid={{uid}}</div>
        <div class="code-box" onclick="copyText('/wishlist?uid={{uid}}')">/wishlist?uid={{uid}}</div>
        <div class="footer-links">
            <a href="https://t.me/NAJMI_ADMIN" target="_blank" class="btn btn-credit">
                <i class="fab fa-telegram"></i><span>Dev: {DEVELOPER_INFO['developer']}</span></a>
            <a href="https://t.me/NAJMI_ADMIN" target="_blank" class="btn btn-power">
                <i class="fas fa-bolt"></i><span>Telegram: @NAJMI_ADMIN</span></a>
        </div>
    </div>
    <script>function copyText(t){{navigator.clipboard.writeText(t);}}</script>
    </body></html>
    """
    return html_content


@app.route('/info', methods=['GET'])
def get_player_info():
    try:
        uid        = request.args.get('uid')
        region     = request.args.get('region', '').upper().strip()
        custom_key = request.args.get('key')
        custom_iv  = request.args.get('iv')
        strict     = request.args.get('strict', '0') == '1'

        if not uid:
            return jsonify({"error": "UID parameter is required"}), 400

        uid_int = int(uid)

        result, used_region = apis_multi_region(
            uid_int, region, custom_key, custom_iv, strict=strict
        )

        result["_region"] = used_region
        return jsonify(result)

    except ValueError:
        return jsonify({"error": "Invalid UID format"}), 400
    except Exception as e:
        print(f"[ERROR] /info: {e}")
        return jsonify({
            "error":   "Could not fetch player info from any region",
            "details": str(e)
        }), 500


@app.route('/wishlist', methods=['GET'])
def get_wishlist_info():
    try:
        uid        = request.args.get('uid')
        region     = request.args.get('region', '').upper().strip()
        custom_key = request.args.get('key')
        custom_iv  = request.args.get('iv')
        strict     = request.args.get('strict', '0') == '1'

        if not uid:
            return jsonify({"error": "UID parameter is required"}), 400

        uid_int = int(uid)

        # Build region order (same logic as /info)
        region_order = []
        if region and region in ALL_REGIONS:
            region_order.append(region)
        cached = uid_region_cache.get(uid_int)
        if cached and cached not in region_order:
            region_order.append(cached)
        if not strict:
            for r in ALL_REGIONS:
                if r not in region_order:
                    region_order.append(r)

        req = GetWishListItems_pb2.CSGetWishListItemsReq()
        req.account_id = uid_int
        hex_data = binascii.hexlify(req.SerializeToString()).decode()
        encrypted_hex = encrypt_aes(hex_data, custom_key, custom_iv)

        errors = []
        for try_region in region_order:
            for base_ep in get_api_endpoints(try_region):
                wishlist_url = base_ep.replace("GetPlayerPersonalShow", "GetWishListItems")
                try:
                    print(f"[TRY-WL] region={try_region} → "
                          f"{wishlist_url.split('//')[1].split('/')[0]}")
                    resp_hex = _post_game(wishlist_url, encrypted_hex, try_region)
                    res = GetWishListItems_pb2.CSGetWishListItemsRes()
                    res.ParseFromString(bytes.fromhex(resp_hex))
                    result = proto_to_dict(res)
                    result["_region"] = try_region
                    return jsonify(result)
                except Exception as e:
                    errors.append(f"{try_region}: {str(e)[:100]}")

        return jsonify({
            "error":   "Could not fetch wishlist from any region",
            "details": errors
        }), 500

    except ValueError:
        return jsonify({"error": "Invalid UID format"}), 400
    except Exception as e:
        print(f"[ERROR] /wishlist: {e}")
        return jsonify({"error": str(e)}), 500


@app.route('/favicon.ico')
def favicon():
    return '', 404


# ============================================================
#                       MAIN
# ============================================================
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5050)