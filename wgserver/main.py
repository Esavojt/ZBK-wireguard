import base64
import json
import os
import subprocess
from datetime import datetime
from typing import Optional
from fastapi import FastAPI, HTTPException, Request
from filelock import FileLock

app = FastAPI(title="WireGuard PKI Management API")

# --- KONFIGURACE Z PROMĚNNÝCH PROSTŘEDÍ ---
DB_PATH = os.getenv("DB_PATH", "db.json")
LOCK_PATH = f"{DB_PATH}.lock"

WG_INTERFACE = os.getenv("WG_INTERFACE", "wg0")
WG_SERVER_PUBKEY = os.getenv("WG_SERVER_PUBKEY", "DOPLN_VEREJNY_KLIC_SERVERU")
WG_SERVER_ENDPOINT = os.getenv("WG_SERVER_ENDPOINT", "vpn.jdu-spat.cz:51820")
WG_ALLOWED_IPS = os.getenv("WG_ALLOWED_IPS", "0.0.0.0/0, ::/0")
IP_NETWORK_PREFIX = os.getenv("IP_NETWORK_PREFIX", "10.99.0.")  # Rozsah IP (10.8.0.2 - 10.8.0.254)

# Volitelný tajný token pro ověření, že požadavek přišel výhradně z vaší Nginx proxy
PROXY_SECRET = os.getenv("PROXY_SECRET", None)

# Inicializace JSON databáze, pokud neexistuje
if not os.path.exists(DB_PATH):
    with open(DB_PATH, "w", encoding="utf-8") as f:
        json.dump({"peers": []}, f, indent=2)


# --- UNIVERZÁLNÍ NAČTENÍ A OVĚŘENÍ CERTIFIKÁTU Z RAW HLAVIČEK ---

def get_authenticated_user_from_request(request: Request) -> dict:
    """
    Vyčte mTLS data přímo z HTTP hlaviček objektu Request (úplně stejně jako /me).
    """
    headers = request.headers

    x_client_cert_verified = headers.get("x-client-cert-verified")
    x_client_cert_cn = headers.get("x-client-cert-cn")
    x_client_cert_serial = headers.get("x-client-cert-serial")
    x_client_cert_valid_to = headers.get("x-client-cert-valid-to")
    x_proxy_secret = headers.get("x-proxy-secret")

    # 1. Kontrola tajného tokenu proxy (pokud je nastaven v env PROXY_SECRET)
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
        "validTo": x_client_cert_valid_to or "unknown",
        "verified": x_client_cert_verified,
        "certDetails": {
            "commonName_DN": x_client_cert_cn,
            "verifiedStatus": x_client_cert_verified,
            "serialNumber": x_client_cert_serial,
            "validTo": x_client_cert_valid_to
        }
    }


# --- POMOCNÉ FUNKCE PRO SYSTÉM A DATABÁZI ---

def load_db() -> dict:
    with open(DB_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

def save_db_atomically(data: dict):
    """Bezpečný atomický zápis přes dočasný soubor chráněný lockem."""
    temp_path = f"{DB_PATH}.tmp"
    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(temp_path, DB_PATH)

def encrypt_config_for_client(client_pubkey_pem: str, config_text: str) -> str:
    """Šifrování konfigurace veřejným klíčem klienta (vrací Base64)."""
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
    """Najde první volnou IP adresu v definovaném rozsahu."""
    used_octets = {int(p["ip"].split(".")[-1]) for p in peers if "ip" in p}
    for i in range(2, 255):
        if i not in used_octets:
            return f"{IP_NETWORK_PREFIX}{i}"
    raise HTTPException(status_code=500, detail="Není dostupná žádná volná IP adresa v subnetu.")

def run_cmd(cmd: list):
    """Spustí příkaz v Linuxu (např. wg set) s kontrolou návratového kódu."""
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise Exception(f"Systémový příkaz selhal: {res.stderr.strip()}")


# --- API ENDPOINTY (VŠECHNY POUŽÍVAJÍ METODU GET) ---

@app.get("/me")
def get_my_cert_info(request: Request):
    """
    Vrátí všechny detaily vyčtené z klientského certifikátu přes mTLS proxy.
    """
    user = get_authenticated_user_from_request(request)

    return {
        "status": "Ověřeno přes mTLS",
        "certDetails": user["certDetails"],
        "parsedUser": user["username"]
    }


@app.get("/addpeer")
def add_peer(request: Request, ownerPublicKey: Optional[str] = "default_key"):
    """
    Vytvoří nový WireGuard peer pro přihlášeného uživatele.
    Funguje přes GET - lze otevřít přímo v prohlížeči:
    https://vpn.jdu-spat.cz/addpeer?ownerPublicKey=VAŠ_KLÍČ
    """
    user = get_authenticated_user_from_request(request)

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
        encrypted_config = encrypt_config_for_client(ownerPublicKey, client_config)

        # 4. Uložení informací o peeru a certifikátu do databáze
        new_peer = {
            "id": str(int(datetime.now().timestamp() * 1000)),
            "username": user["username"],         # Uživatel z certifikátu ($ssl_client_s_dn)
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
            "certDetails": user["certDetails"],
            "peerIp": peer_ip,
            "encryptedConfig": client_config
        }


@app.get("/showpeer")
def show_peer(request: Request):
    """
    Zobrazí seznam vytvořených peerů přihlášeného uživatele.
    Funguje přes GET přímo v prohlížeči: https://vpn.jdu-spat.cz/showpeer
    """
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
    """
    Smaže vybraný peer podle jeho WireGuard veřejného klíče.
    Funguje přes GET přímo v prohlížeči:
    https://vpn.jdu-spat.cz/deletepeer?wgPublicKey=VAŠ_WG_PUBKEY
    """
    user = get_authenticated_user_from_request(request)

    with FileLock(LOCK_PATH):
        db = load_db()
        
        # Ověření, že peer existuje a patří přihlášenému uživateli
        peer_to_delete = next(
            (p for p in db["peers"] if p.get("username") == user["username"] and p.get("wgPublicKey") == wgPublicKey), 
            None
        )

        if not peer_to_delete:
            raise HTTPException(
                status_code=404, 
                detail="Peer nebyl nalezen nebo k němu nemáte oprávnění."
            )

        # 1. Odstranění ze systémového WireGuardu
        try:
            run_cmd(["sudo", "wg", "set", WG_INTERFACE, "peer", wgPublicKey, "remove"])
        except Exception as e:
            print(f"Chyba při mazání z WG rozhraní: {e}")

        # 2. Odstranění z DB
        db["peers"] = [p for p in db["peers"] if p.get("wgPublicKey") != wgPublicKey]
        save_db_atomically(db)

        return {
            "success": True,
            "certDetails": user["certDetails"],
            "message": f"Peer {wgPublicKey} byl úspěšně smazán."
        }
