import base64
import json
import os
import subprocess
from datetime import datetime
from typing import Optional
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from filelock import FileLock

app = FastAPI(title="WireGuard PKI Management API")

# --- KONFIGURACE Z PROMĚNNÝCH PROSTŘEDÍ ---
DB_PATH = os.getenv("DB_PATH", "db.json")
LOCK_PATH = f"{DB_PATH}.lock"

WG_INTERFACE = os.getenv("WG_INTERFACE", "wg0")
WG_SERVER_PUBKEY = os.getenv("WG_SERVER_PUBKEY", "DOPLNE_VEREJNY_KLIC_SERVERU")
WG_SERVER_ENDPOINT = os.getenv("WG_SERVER_ENDPOINT", "vpn.vasedomena.cz:51820")
WG_ALLOWED_IPS = os.getenv("WG_ALLOWED_IPS", "0.0.0.0/0, ::/0")
IP_NETWORK_PREFIX = os.getenv("IP_NETWORK_PREFIX", "10.8.0.")  # Rozsah IP (10.8.0.2 - 10.8.0.254)

# Volitelný tajný token pro ověření, že požadavek přišel výhradně z vaší Nginx proxy
PROXY_SECRET = os.getenv("PROXY_SECRET", None)

# Inicializace JSON databáze, pokud neexistuje
if not os.path.exists(DB_PATH):
    with open(DB_PATH, "w", encoding="utf-8") as f:
        json.dump({"peers": []}, f, indent=2)


# --- POMOCNÁ FUNKCE PRO OVĚŘENÍ PROXY A MTLS HLAVIČEK ---

def get_authenticated_user(
    x_client_cert_verified: Optional[str],
    x_client_cert_cn: Optional[str],
    x_client_cert_serial: Optional[str],
    x_client_cert_valid_to: Optional[str],
    x_proxy_secret: Optional[str]
) -> dict:
    """Ověří, že požadavek prošel přes Nginx proxy a klientský mTLS certifikát byl platný."""
    
    # 1. Kontrola tajného tokenu proxy (pokud je nastaven)
    if PROXY_SECRET and x_proxy_secret != PROXY_SECRET:
        raise HTTPException(
            status_code=403, 
            detail="Neautorizovaný přístup: Požadavek neprošel skrze schválenou reverzní proxy."
        )

    # 2. Kontrola stavu mTLS z Nginx hlavičky
    if x_client_cert_verified != "SUCCESS" or not x_client_cert_cn:
        raise HTTPException(
            status_code=401, 
            detail="Neplatný nebo chybějící klientský mTLS certifikát."
        )

    return {
        "username": x_client_cert_cn,
        "certId": x_client_cert_serial or "unknown-id",
        "validTo": x_client_cert_valid_to or "unknown"
    }


# --- POMOCNÉ FUNKCE PRO SYSTÉM A DATABÁZI ---

def load_db() -> dict:
    with open(DB_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

def save_db_atomically(data: dict):
    """Bezpečný atomický zápis přes dočasný soubor chráněný locks."""
    temp_path = f"{DB_PATH}.tmp"
    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(temp_path, DB_PATH)

def encrypt_config_for_client(client_pubkey_pem: str, config_text: str) -> str:
    """Šifrování konfigurace veřejným klíčem klienta (aktuálně Base64)."""
    return base64.b64encode(config_text.encode("utf-8")).decode("utf-8")

def generate_wg_keypair() -> tuple[str, str]:
    """Vygeneruje novou dvojici klíčů pro WireGuard rozhraní klienta."""
    try:
        privkey = subprocess.check_output(["wg", "genkey"]).decode("utf-8").strip()
        pubkey = subprocess.check_output(
            ["wg", "pubkey"], input=privkey.encode("utf-8")
        ).decode("utf-8").strip()
        return privkey, pubkey
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Chyba při generování WG klíčů v OS: {str(e)}"
        )

def get_next_available_ip(peers: list) -> str:
    """Najde první volnou IP adresi v definovaném rozsahu."""
    used_octets = {int(p["ip"].split(".")[-1]) for p in peers if "ip" in p}
    for i in range(2, 255):
        if i not in used_octets:
            return f"{IP_NETWORK_PREFIX}{i}"
    raise HTTPException(status_code=500, detail="Není dostupná žádná volná IP adresa v subnetu.")

def run_cmd(cmd: list):
    """Spustí příkaz v Linuxu (např. wg set) s kontrolou navratového kódu."""
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise Exception(f"Systémový příkaz selhal: {res.stderr.strip()}")


# --- SCHÉMATA POPTÁVEK (JSON BODY) ---

class AddPeerRequest(BaseModel):
    ownerPublicKey: str  # Veřejný klíč klienta z PKI pro zašifrování konfigu

class DeletePeerRequest(BaseModel):
    wgPublicKey: str  # Veřejný klíč konkrétního WireGuard peeru ke smazání


# --- API ENDPOINTY ---

from fastapi import Request

@app.get("/info")
def get_all_headers(request: Request):
    """
    Vrátí kompletní výpis všech HTTP hlaviček doručených v požadavku.
    """
    return {
        "client_ip": request.client.host if request.client else "unknown",
        "method": request.method,
        "url": str(request.url),
        "headers": dict(request.headers)
    }


@app.get("/me")
def get_my_cert_info(
    x_client_cert_cn: Optional[str] = Header(None),
    x_client_cert_verified: Optional[str] = Header(None),
    x_client_cert_serial: Optional[str] = Header(None),
    x_client_cert_valid_to: Optional[str] = Header(None),
    x_proxy_secret: Optional[str] = Header(None)
):
    """
    Vrátí všechny detaily vyčtené z klientského certifikátu přes mTLS proxy.
    """
    # 1. Ověříme, že požadavek prošel přes schválenou proxy a mTLS bylo úspěšné
    user = get_authenticated_user(
        x_client_cert_verified,
        x_client_cert_cn,
        x_client_cert_serial,
        x_client_cert_valid_to,
        x_proxy_secret
    )

    # 2. Vrátíme kompletní přehled načtených hlaviček z certifikátu
    return {
        "status": "Ověřeno přes mTLS",
        "certDetails": {
            "commonName_DN": x_client_cert_cn,         # Obsah X-Client-Cert-CN ($ssl_client_s_dn)
            "verifiedStatus": x_client_cert_verified,  # Obsah X-Client-Cert-Verified ($ssl_client_verify)
            "serialNumber": x_client_cert_serial,     # Obsah X-Client-Cert-Serial ($ssl_client_serial)
            "validTo": x_client_cert_valid_to          # Obsah X-Client-Cert-Valid-To ($ssl_client_v_end)
        },
        "parsedUser": user["username"]
    }

@app.post("/addpeer")
def add_peer(
    req: AddPeerRequest,
    x_client_cert_cn: Optional[str] = Header(None),
    x_client_cert_verified: Optional[str] = Header(None),
    x_client_cert_serial: Optional[str] = Header(None),
    x_client_cert_valid_to: Optional[str] = Header(None),
    x_proxy_secret: Optional[str] = Header(None)
):
    """Vytvoří nový WireGuard peer pro přihlášeného uživatele."""
    user = get_authenticated_user(
        x_client_cert_verified, x_client_cert_cn, x_client_cert_serial, x_client_cert_valid_to, x_proxy_secret
    )

    with FileLock(LOCK_PATH):
        db = load_db()
        peer_ip = get_next_available_ip(db["peers"])
        priv_key, pub_key = generate_wg_keypair()

        # 1. Přidání peeru do běžícího rozhraní WireGuardu přes sudo
        run_cmd(["sudo", "wg", "set", WG_INTERFACE, "peer", pub_key, "allowed-ips", f"{peer_ip}/32"])

        # 2. Sestavení konfigurace pro klienta
        client_config = f"""[Interface]
PrivateKey = {priv_key}
Address = {peer_ip}/32

[Peer]
PublicKey = {WG_SERVER_PUBKEY}
Endpoint = {WG_SERVER_ENDPOINT}
AllowedIPs = {WG_ALLOWED_IPS}
PersistentKeepalive = 25"""

        # 3. Zašifrování konfigu
        encrypted_config = encrypt_config_for_client(req.ownerPublicKey, client_config)

        # 4. Uložení informací o peeru a certifikátu do databáze
        new_peer = {
            "id": str(int(datetime.now().timestamp() * 1000)),
            "username": user["username"],         # Uživatel z certifikátu
            "certId": user["certId"],             # Sériové číslo certifikátu
            "certValidTo": user["validTo"],       # Expirace certifikátu
            "wgPublicKey": pub_key,               # Veřejný klíč peeru ve WG
            "ip": peer_ip,
            "createdAt": datetime.now().isoformat()
        }

        db["peers"].append(new_peer)
        save_db_atomically(db)

        return {
            "success": True,
            "peerIp": peer_ip,
            "encryptedConfig": encrypted_config
        }


@app.get("/showpeer")
def show_peer(
    x_client_cert_cn: Optional[str] = Header(None),
    x_client_cert_verified: Optional[str] = Header(None),
    x_client_cert_serial: Optional[str] = Header(None),
    x_client_cert_valid_to: Optional[str] = Header(None),
    x_proxy_secret: Optional[str] = Header(None)
):
    """Zobrazí seznam vylepšených/vytvořených peerů přihlášeného uživatele."""
    user = get_authenticated_user(
        x_client_cert_verified, x_client_cert_cn, x_client_cert_serial, x_client_cert_valid_to, x_proxy_secret
    )

    with FileLock(LOCK_PATH):
        db = load_db()
        user_peers = [p for p in db["peers"] if p.get("username") == user["username"]]

    return {"user": user["username"], "peers": user_peers}


@app.post("/deletepeer")
def delete_peer(
    req: DeletePeerRequest,
    x_client_cert_cn: Optional[str] = Header(None),
    x_client_cert_verified: Optional[str] = Header(None),
    x_client_cert_serial: Optional[str] = Header(None),
    x_client_cert_valid_to: Optional[str] = Header(None),
    x_proxy_secret: Optional[str] = Header(None)
):
    """Smaže vybraný peer (uživatel může mazat pouze své vlastní peery)."""
    user = get_authenticated_user(
        x_client_cert_verified, x_client_cert_cn, x_client_cert_serial, x_client_cert_valid_to, x_proxy_secret
    )

    with FileLock(LOCK_PATH):
        db = load_db()
        
        # Ověření, že peer existuje a patří přihlášenému uživateli
        peer_to_delete = next(
            (p for p in db["peers"] if p.get("username") == user["username"] and p.get("wgPublicKey") == req.wgPublicKey), 
            None
        )

        if not peer_to_delete:
            raise HTTPException(
                status_code=404, 
                detail="Peer nebyl nalezen nebo k němu nemáte oprávnění."
            )

        # 1. Odstranění ze systémového WireGuardu
        try:
            run_cmd(["sudo", "wg", "set", WG_INTERFACE, "peer", req.wgPublicKey, "remove"])
        except Exception as e:
            print(f"Chyba při mazání z WG rozhraní: {e}")

        # 2. Odstranění z DB
        db["peers"] = [p for p in db["peers"] if p.get("wgPublicKey") != req.wgPublicKey]
        save_db_atomically(db)

        return {"success": True, "message": f"Peer {req.wgPublicKey} byl úspěšně smazán."}
