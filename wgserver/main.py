import base64
import json
import os
import subprocess
from datetime import datetime
from typing import Optional, Dict, Any
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from filelock import FileLock
from contextlib import asynccontextmanager
from pydantic import BaseModel

# --- KONFIGURACE Z PROMĚNNÝCH PROSTŘEDÍ ---
DB_PATH = os.getenv("DB_PATH", "db.json")
LOCK_PATH = f"{DB_PATH}.lock"

WG_INTERFACE = os.getenv("WG_INTERFACE", "wg0")
WG_SERVER_PUBKEY = os.getenv("WG_SERVER_PUBKEY", "DOPLN_VEREJNY_KLIC_SERVERU")
WG_SERVER_ENDPOINT = os.getenv("WG_SERVER_ENDPOINT", "vpn.jdu-spat.cz:51820")
WG_ALLOWED_IPS = os.getenv("WG_ALLOWED_IPS", "0.0.0.0/0, ::/0")
IP_NETWORK_PREFIX = os.getenv("IP_NETWORK_PREFIX", "10.99.0.")

PROXY_SECRET = os.getenv("PROXY_SECRET", None)
VPN_WEBHOOK_SECRET = os.getenv("VPN_WEBHOOK_SECRET", None)

if not os.path.exists(DB_PATH):
    with open(DB_PATH, "w", encoding="utf-8") as f:
        json.dump({"peers": []}, f, indent=2)


# --- PYDANTIC MODELY ---

class RevokeWebhookPayload(BaseModel):
    serial_number: Optional[str] = None
    serial: Optional[str] = None
    status: Optional[str] = None
    revoked_at: Optional[str] = None
    ca: Optional[str] = None


# --- POMOCNÉ FUNKCE ---

def normalize_serial(serial: Optional[str]) -> str:
    """
    Normalizuje sériové číslo certifikátu pro bezpečné porovnání.
    Odstraní mezery, dvojtečky, předpony '0x' a převede vše na malá písmena.
    """
    if not serial:
        return ""
    s = str(serial).strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    s = s.replace(":", "")
    return s.lstrip("0") or "0"

def get_authenticated_user_from_request(request: Request) -> dict:
    headers = request.headers

    x_client_cert_verified = headers.get("x-client-cert-verified")
    x_client_cert_cn = headers.get("x-client-cert-cn")
    x_client_cert_serial = headers.get("x-client-cert-serial")
    x_client_cert_valid_to = headers.get("x-client-cert-valid-to")
    x_proxy_secret = headers.get("x-proxy-secret")

    if PROXY_SECRET and x_proxy_secret != PROXY_SECRET:
        raise HTTPException(
            status_code=403, 
            detail="Neautorizovaný přístup: Požadavek neprošel skrze schválenou reverzní proxy."
        )

    if x_client_cert_verified != "SUCCESS" or not x_client_cert_cn:
        raise HTTPException(
            status_code=401, 
            detail="Neplatný nebo chybějící klientský mTLS certifikát."
        )

    email = "Neznámý email"
    if "emailAddress=" in x_client_cert_cn:
        for part in x_client_cert_cn.split(","):
            if "emailAddress=" in part:
                email = part.split("=")[1].strip()
    elif "@" in x_client_cert_cn:
        for part in x_client_cert_cn.split(","):
            if "@" in part:
                email = part.split("=")[-1].strip()

    return {
        "username": x_client_cert_cn,
        "email": email,
        "certId": x_client_cert_serial or "unknown-id",
        "validTo": x_client_cert_valid_to or "unknown",
        "verified": x_client_cert_verified,
        "certDetails": {
            "commonName_DN": x_client_cert_cn,
            "verifiedStatus": x_client_cert_verified,
            "serialNumber": x_client_cert_serial,
            "validTo": x_client_cert_valid_to
        }
    }

def load_db() -> dict:
    with open(DB_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

def save_db_atomically(data: dict):
    temp_path = f"{DB_PATH}.tmp"
    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(temp_path, DB_PATH)

def encrypt_config_for_client(client_pubkey_pem: str, config_text: str) -> str:
    return base64.b64encode(config_text.encode("utf-8")).decode("utf-8")

def generate_wg_keypair() -> tuple[str, str]:
    try:
        privkey = subprocess.check_output(["wg", "genkey"]).decode("utf-8").strip()
        pubkey = subprocess.check_output(
            ["wg", "pubkey"], input=privkey.encode("utf-8")
        ).decode("utf-8").strip()
        return privkey, pubkey
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Chyba při generování WG klíčů: {str(e)}")

def get_next_available_ip(peers: list) -> str:
    used_octets = {int(p["ip"].split(".")[-1]) for p in peers if "ip" in p}
    for i in range(2, 255):
        if i not in used_octets:
            return f"{IP_NETWORK_PREFIX}{i}"
    raise HTTPException(status_code=500, detail="Není dostupná žádná volná IP adresa.")

def run_cmd(cmd: list):
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise Exception(f"Systémový příkaz selhal: {res.stderr.strip()}")

def sync_db_peers_to_wireguard():
    """
    Při startu API vyčistí všechny stávající peery z rozhraní WG_INTERFACE 
    a následně načte a vloží platné peery z db.json.
    """
    try:
        # 1. Vyčištění rozhraní WireGuard
        existing_peers_raw = subprocess.check_output(
            ["sudo", "wg", "show", WG_INTERFACE, "peers"]
        ).decode("utf-8").strip()

        if existing_peers_raw:
            existing_peers = existing_peers_raw.split()
            for pub_key in existing_peers:
                run_cmd(["sudo", "wg", "set", WG_INTERFACE, "peer", pub_key, "remove"])
            print(f"[STARTUP] Vyčištěno {len(existing_peers)} starých peerů z rozhraní {WG_INTERFACE}.")

        # 2. Obnova peerů z db.json
        db = load_db()
        peers = db.get("peers", [])
        for peer in peers:
            pub_key = peer.get("wgPublicKey")
            ip = peer.get("ip")
            if pub_key and ip:
                run_cmd(["sudo", "wg", "set", WG_INTERFACE, "peer", pub_key, "allowed-ips", f"{ip}/32"])
        print(f"[STARTUP] Úspěšně načteno a obnoveno {len(peers)} peerů z db.json.")
    except Exception as e:
        print(f"[STARTUP CHYBA] Obnova peerů z DB selhala: {e}")

@asynccontextmanager
async def lifespan(app: FastAPI):
    sync_db_peers_to_wireguard()
    yield

app = FastAPI(title="WireGuard PKI Management API & Web", lifespan=lifespan)


# --- WEBOVÉ ROZHRANÍ (DEFAULT DASHBOARD /) ---

@app.get("/", response_class=HTMLResponse)
def index_page():
    return """
    <!DOCTYPE html>
    <html lang="cs">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>vpn.jdu-spat.cz | WireGuard Manager</title>
        <script src="https://cdn.tailwindcss.com"></script>
    </head>
    <body class="bg-slate-900 text-slate-100 min-h-screen p-4 md:p-8 font-sans">
        <div class="max-w-4xl mx-auto space-y-6">
            
            <div class="bg-slate-800 border border-slate-700 rounded-xl p-6 shadow-xl flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
                <div>
                    <h1 class="text-3xl font-black tracking-wider text-emerald-400 uppercase">
                        VPN.JDU-SPAT.CZ
                    </h1>
                    <p class="text-xs text-slate-400 mt-1 uppercase tracking-widest font-semibold">WireGuard Peer Management Portal</p>
                </div>
                
                <div class="bg-slate-900/80 border border-slate-700/80 px-4 py-2.5 rounded-lg text-right w-full md:w-auto">
                    <div class="flex items-center justify-end gap-2">
                        <span class="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
                        <span id="userName" class="text-sm font-bold text-slate-200">Načítám...</span>
                    </div>
                    <div id="userEmail" class="text-xs font-mono text-emerald-400 mt-0.5">načítám email...</div>
                </div>
            </div>

            <div class="bg-slate-800 rounded-lg p-5 border border-slate-700 shadow-lg">
                <h2 class="text-lg font-semibold text-slate-200 mb-3 flex items-center gap-2">
                    <svg class="w-5 h-5 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"></path></svg>
                    Detaily klientského mTLS certifikátu
                </h2>
                <div id="certInfo" class="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm font-mono text-slate-300">
                    <div class="bg-slate-900/60 p-3 rounded">Načítání informací z certifikátu...</div>
                </div>
            </div>

            <div class="bg-slate-800 rounded-lg p-5 border border-slate-700 shadow-lg">
                <div class="flex justify-between items-center mb-4">
                    <h2 class="text-lg font-semibold text-slate-200">Moje WireGuard Peery</h2>
                    <button onclick="addPeer()" class="bg-emerald-600 hover:bg-emerald-500 text-white font-medium px-4 py-2 rounded-md transition text-sm flex items-center gap-1 shadow">
                        + Vytvořit nový Peer
                    </button>
                </div>

                <div id="peersList" class="space-y-3">
                    <div class="text-slate-400 text-sm">Načítání peerů...</div>
                </div>
            </div>

            <div id="configModal" class="hidden fixed inset-0 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4 z-50">
                <div class="bg-slate-800 border border-slate-700 rounded-lg max-w-xl w-full p-6 space-y-4 shadow-2xl">
                    <h3 class="text-lg font-bold text-emerald-400">Nová konfigurace vytvořena</h3>
                    <p class="text-sm text-slate-300">Konfigurace (Base64 / Encrypted):</p>
                    <textarea id="configText" readonly class="w-full h-32 bg-slate-900 border border-slate-700 rounded p-3 font-mono text-xs text-emerald-300 select-all focus:outline-none"></textarea>
                    <div class="flex justify-end gap-2">
                        <button onclick="closeModal()" class="bg-slate-700 hover:bg-slate-600 text-white px-4 py-2 rounded text-sm">Zavřít</button>
                    </div>
                </div>
            </div>

        </div>

        <script>
            async function loadMe() {
                try {
                    const res = await fetch('/me');
                    const data = await res.json();
                    
                    if (data.certDetails) {
                        document.getElementById('userName').innerText = data.parsedUser || 'Ověřený Uživatel';
                        document.getElementById('userEmail').innerText = data.email || 'Bez emailu';
                        
                        document.getElementById('certInfo').innerHTML = `
                            <div class="bg-slate-900/60 p-3 rounded"><span class="text-slate-500 block text-xs">DN:</span> ${data.certDetails.commonName_DN || '-'}</div>
                            <div class="bg-slate-900/60 p-3 rounded"><span class="text-slate-500 block text-xs">Stav mTLS:</span> <span class="text-emerald-400 font-bold">${data.certDetails.verifiedStatus || '-'}</span></div>
                            <div class="bg-slate-900/60 p-3 rounded"><span class="text-slate-500 block text-xs">Sériové číslo:</span> ${data.certDetails.serialNumber || '-'}</div>
                            <div class="bg-slate-900/60 p-3 rounded"><span class="text-slate-500 block text-xs">Platnost do:</span> ${data.certDetails.validTo || '-'}</div>
                        `;
                    }
                } catch (e) {
                    document.getElementById('certInfo').innerHTML = `<div class="text-red-400 font-sans">Chyba při načítání certifikátu.</div>`;
                }
            }

            async function loadPeers() {
                try {
                    const res = await fetch('/showpeer');
                    const data = await res.json();
                    const container = document.getElementById('peersList');

                    if (!data.peers || data.peers.length === 0) {
                        container.innerHTML = `<div class="text-slate-500 text-sm italic">Nemáte vytvořené žádné peery.</div>`;
                        return;
                    }

                    container.innerHTML = data.peers.map(p => `
                        <div class="bg-slate-900 p-4 rounded-lg border border-slate-700/60 flex flex-col md:flex-row justify-between items-start md:items-center gap-3">
                            <div class="font-mono text-sm space-y-1">
                                <div class="flex items-center gap-2">
                                    <span class="text-emerald-400 font-bold">${p.ip}</span>
                                    <span class="text-xs text-slate-500">(${new Date(p.createdAt).toLocaleString()})</span>
                                </div>
                                <div class="text-xs text-slate-400 truncate max-w-md">Public Key: ${p.wgPublicKey}</div>
                                <div class="text-xs text-slate-500">Cert Serial: ${p.certSerial || '-'}</div>
                            </div>
                            <button onclick="deletePeer('${p.wgPublicKey}')" class="bg-red-950/60 hover:bg-red-900 text-red-300 border border-red-800/50 px-3 py-1.5 rounded text-xs transition">
                                Smazat
                            </button>
                        </div>
                    `).join('');
                } catch (e) {
                    document.getElementById('peersList').innerHTML = `<div class="text-red-400 text-sm">Chyba při načítání peerů.</div>`;
                }
            }

            async function addPeer() {
                try {
                    const res = await fetch('/addpeer');
                    const data = await res.json();
                    if (data.success) {
                        document.getElementById('configText').value = data.encryptedConfig;
                        document.getElementById('configModal').classList.remove('hidden');
                        loadPeers();
                    } else {
                        alert("Chyba při vytváření peeru: " + (data.detail || "Neznámá chyba"));
                    }
                } catch (e) {
                    alert("Chyba při spojení se serverem.");
                }
            }

            async function deletePeer(wgKey) {
                if (!confirm("Opravdu chcete smazat tento peer?")) return;
                try {
                    const res = await fetch(`/deletepeer?wgPublicKey=${encodeURIComponent(wgKey)}`);
                    const data = await res.json();
                    if (data.success) {
                        loadPeers();
                    } else {
                        alert("Chyba při mazání: " + (data.detail || "Neznámá chyba"));
                    }
                } catch (e) {
                    alert("Chyba při spojení se serverem.");
                }
            }

            function closeModal() {
                document.getElementById('configModal').classList.add('hidden');
            }

            loadMe();
            loadPeers();
        </script>
    </body>
    </html>
    """


# --- API ENDPOINTY ---

@app.get("/me")
def get_my_cert_info(request: Request):
    user = get_authenticated_user_from_request(request)
    return {
        "status": "Ověřeno přes mTLS",
        "certDetails": user["certDetails"],
        "parsedUser": user["username"],
        "email": user["email"]
    }

@app.get("/addpeer")
def add_peer(request: Request, ownerPublicKey: Optional[str] = "default_key"):
    user = get_authenticated_user_from_request(request)

    with FileLock(LOCK_PATH):
        db = load_db()
        peer_ip = get_next_available_ip(db["peers"])
        priv_key, pub_key = generate_wg_keypair()

        try:
            run_cmd(["sudo", "wg", "set", WG_INTERFACE, "peer", pub_key, "allowed-ips", f"{peer_ip}/32"])
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

        client_config = f"""[Interface]
PrivateKey = {priv_key}
DNS = 1.1.1.1, 8.8.8.8
Address = {peer_ip}/32

[Peer]
PublicKey = {WG_SERVER_PUBKEY}
Endpoint = {WG_SERVER_ENDPOINT}
AllowedIPs = {WG_ALLOWED_IPS}
PersistentKeepalive = 25"""

        encrypted_config = encrypt_config_for_client(ownerPublicKey, client_config)

        new_peer = {
            "id": str(int(datetime.now().timestamp() * 1000)),
            "username": user["username"],
            "certSerial": user["certId"],
            "certValidTo": user["validTo"],
            "wgPublicKey": pub_key,
            "ip": peer_ip,
            "createdAt": datetime.now().isoformat()
        }

        db["peers"].append(new_peer)
        save_db_atomically(db)

        return {
            "success": True,
            "certDetails": user["certDetails"],
            "peerIp": peer_ip,
            "encryptedConfig": client_config
        }

@app.get("/showpeer")
def show_peer(request: Request):
    user = get_authenticated_user_from_request(request)
    with FileLock(LOCK_PATH):
        db = load_db()
        user_peers = [p for p in db["peers"] if p.get("username") == user["username"]]

    return {
        "user": user["username"],
        "certDetails": user["certDetails"],
        "peers": user_peers
    }

@app.get("/deletepeer")
def delete_peer(request: Request, wgPublicKey: str):
    user = get_authenticated_user_from_request(request)

    with FileLock(LOCK_PATH):
        db = load_db()
        
        peer_to_delete = next(
            (p for p in db["peers"] if p.get("username") == user["username"] and p.get("wgPublicKey") == wgPublicKey), 
            None
        )

        if not peer_to_delete:
            raise HTTPException(
                status_code=404, 
                detail="Peer nebyl nalezen nebo k němu nemáte oprávnění."
            )

        try:
            run_cmd(["sudo", "wg", "set", WG_INTERFACE, "peer", wgPublicKey, "remove"])
        except Exception as e:
            print(f"Chyba při mazání z WG rozhraní: {e}")

        db["peers"] = [p for p in db["peers"] if p.get("wgPublicKey") != wgPublicKey]
        save_db_atomically(db)

        return {
            "success": True,
            "certDetails": user["certDetails"],
            "message": f"Peer {wgPublicKey} byl úspěšně smazán."
        }


# --- CA REVOCATION WEBHOOK ENDPOINT ---

@app.post("/api/revoke-webhook")
async def revoke_webhook(payload: RevokeWebhookPayload, request: Request):
    """
    Webhook endpoint pro přispívající notifikace z CA o revokaci.
    Odstraní nalezené peery z rozhraní WireGuardu i z DB.
    """
    incoming_secret = request.headers.get("x-webhook-secret")
    expected_secret = VPN_WEBHOOK_SECRET or PROXY_SECRET
    if expected_secret and incoming_secret != expected_secret:
        raise HTTPException(
            status_code=403, 
            detail="Neautorizovaný webhook: Neplatný secret."
        )

    raw_target_serial = payload.serial_number or payload.serial
    if not raw_target_serial:
        raise HTTPException(
            status_code=400, 
            detail="Chybí sériové číslo certifikátu (serial nebo serial_number)."
        )

    target_serial = normalize_serial(raw_target_serial)
    deleted_pubkeys = []

    with FileLock(LOCK_PATH):
        db = load_db()
        peers = db.get("peers", [])

        peers_to_remove = [p for p in peers if normalize_serial(p.get("certSerial")) == target_serial]

        for p in peers_to_remove:
            pub_key = p.get("wgPublicKey")
            if pub_key:
                try:
                    run_cmd(["sudo", "wg", "set", WG_INTERFACE, "peer", pub_key, "remove"])
                    deleted_pubkeys.append(pub_key)
                except Exception as e:
                    print(f"Chyba při odebírání WG peeru {pub_key}: {e}")

        if peers_to_remove:
            db["peers"] = [p for p in peers if normalize_serial(p.get("certSerial")) != target_serial]
            save_db_atomically(db)

    print(f"[WEBHOOK REVOCATION] Revokován certifikát serial={raw_target_serial} (norm: {target_serial}). Odstraněno peerů: {len(deleted_pubkeys)}.")

    return {
        "success": True,
        "serial": raw_target_serial,
        "normalized_serial": target_serial,
        "removed_peers_count": len(deleted_pubkeys),
        "removed_peers": deleted_pubkeys
    }
