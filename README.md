# 🛡️ Pokročilá konfigurace VPN pomocí WireGuard (`jdu-spat.cz`)

> **Projekt ZBK** | Autoři: **Jurásek Štěpán**, **Otahal Vojtěch**  
> Komplexní řešení pro správu vzdáleného přístupu do firemního intranetu pomocí protokolu **WireGuard**, vlastní **Certifikační Autority (OpenSSL PKI)**, autentizace **mTLS** a automatizované revokace skrze **HTTP Webhook**.

---

## 📋 Obsah

- [O projektu](#-o-projektu)
- [Architektura a životní cyklus](#-architektura-a-životní-cyklus)
- [Topologie a porovnání s existujícími nástroji](#-topologie-a-porovnání-s-existujícími-nástroji)
- [Struktura repozitáře](#-struktura-repozitáře)
- [Instalace a spuštění](#-instalace-a-spuštění)
  - [1. CA Server (`ca.jdu-spat.cz`)](#1-ca-server-cajdu-spatcz)
  - [2. VPN Portál (`vpn.jdu-spat.cz`)](#2-vpn-portál-vpnjdu-spatcz)
  - [3. Konfigurace Nginx (mTLS & CRL)](#3-konfigurace-nginx-mtls--crl)
- [REST API & Revokační Webhook](#-rest-api--revokační-webhook)
- [Výkonnostní testování (`iperf3`)](#-výkonnostní-testování-iperf3)
- [Licence a reference](#-licence-a-reference)

---

## 🚀 O projektu

Statické konfigurace WireGuardu trpí při nasazení ve firemním prostředí několika omezeními: chybí přímá vazba kryptografických klíčů na identitu zaměstnance, ruční distribuce klíčů je náchylná k chybám a odebrání přístupu odcházejícímu uživateli bývá zdlouhavé.

Tento projekt řeší tyto nedostatky propojením dvou samostatných mikroslužeb napsaných v jazyce **Python (FastAPI)**:

1. **Certifikační Autorita (`ca.jdu-spat.cz`)** – spravuje interní PKI infrastrukturu (OpenSSL), vydává klientské X.509 certifikáty (`.p12` / `.pem`), publikuje kořenový certifikát (`/ca.crt`) i revokační seznam (`/crl.pem`) a při zneplatnění certifikátu odesílá webhook.
2. **VPN Portál (`vpn.jdu-spat.cz`)** – ověřuje uživatele pomocí obousměrného TLS (**mTLS**) na reverzní proxy Nginx, dynamicky generuje páry klíčů WireGuard, přiděluje volné IP adresy, konfiguruje rozhraní `wg0` přímo v jádře Linuxu a při přijetí revokačního webhooku uživatele okamžitě odpojí.

---

## 🔄 Architektura a životní cyklus

```text
+-------------------+       1. Vydání certifikátu (.p12)       +-------------------+
|   Administrátor   | ---------------------------------------> |   ca.jdu-spat.cz  |
+-------------------+                                          |  (OpenSSL + API)  |
          |                                                    +-------------------+
          | 2. Předání certifikátu                               |               |
          v                                      4. Ověření CRL  |               | 5. POST /api/revoke-webhook
+-------------------+                            (/crl.pem)      v               v
|     Uživatel      | --- 3. mTLS + WG tunel ---> [ Nginx Proxy ] ---> [ vpn.jdu-spat.cz ]
+-------------------+                                                    (wg0 + db.json)
                                                                                 |
                                                                                 v
                                                                   [ Firemní Intranet ]
                                                                     (10.88.0.0/24)
```

1. **Vydání certifikátu:** Administrátor vytvoří certifikát na `ca.jdu-spat.cz`. Backend automaticky odstraní diakritiku pro pole `CN` (prevence poškození kódování v HTTP hlavičkách Nginxu) a vyexportuje balíček PKCS#12 (`.p12`).
2. **mTLS Autentizace:** Uživatel importuje certifikát do prohlížeče a přistoupí na `vpn.jdu-spat.cz`. Nginx ověří certifikát vůči Root CA a CRL seznamu a předá ověřenou identitu (`CN`, `Serial`) backendu.
3. **Alokace tunelu:** VPN portál vygeneruje privátní a veřejný klíč (`wg genkey`), přidělí volnou IP z rozsahu `10.98.0.0/24`, uloží záznam do `db.json` (chráněno `filelock`) a aktivuje peer v jádře (`wg set wg0 peer ...`).
4. **Okamžitá revokace:** Při revokaci certifikátu na CA serveru se přegeneruje `crl.pem` a odešle se HTTP POST webhook na VPN portál, který okamžitě odstraní peer z rozhraní `wg0` i z databáze.

---

## ⚖️ Topologie a porovnání s existujícími nástroji

V rámci projektu byly v testbedu ověřeny obě základní síťové topologie WireGuardu:
- **1:1 (Point-to-Point):** Přímé propojení dvou uzlů (`10.98.0.1` ↔ `10.98.0.2`), využité pro izolované měření propustnosti.
- **N:1 (Hub-and-Spoke):** Centrální VPN brána obsluhující $N$ vzdálených klientů (včetně klientů za domácím NATem) se směrováním do intranetu (`10.88.0.0/24`).

| Nástroj / Řešení | Autentizace | Napojení na PKI / CRL | Automatická revokace v jádře |
| :--- | :--- | :---: | :---: |
| **wg-easy** | Sdílené heslo | ❌ | ❌ |
| **Tailscale / Headscale** | OAuth2 / OIDC (proprietární klient) | ❌ | ⚠️ (přes koordinační server) |
| **Naše řešení (`jdu-spat.cz`)** | **X.509 Klientský certifikát (mTLS)** | ✅ (`RFC 5280`) | ✅ (okamžitě přes Webhook) |

---

## 📁 Struktura repozitáře

```text
.
├── caserver/                  # Certifikační autorita (ca.jdu-spat.cz)
│   ├── main.py                # FastAPI aplikace, Web UI a REST API
│   ├── ca_manager.py          # Wrapper nad OpenSSL (vydávání, CRL, export .p12)
│   ├── config.py              # Konfigurace prostředí (.env)
│   ├── test_caserver.py       # Automatizované integrační testy
│   └── pyproject.toml         # Závislosti projektu (uv / Python >= 3.12)
│
├── vpn-portal/                # VPN portál a správa WireGuardu (vpn.jdu-spat.cz)
│   ├── main.py                # FastAPI aplikace, mTLS hlavičky, /api/revoke-webhook
│   ├── db.json                # Perzistentní databáze aktivních peerů
│   ├── requirements.txt       # Python závislosti (fastapi, uvicorn, filelock)
│   └── .env.example           # Vzorová konfigurace síťového rozsahu a webhook tajemství
│
└── docs/                      # Technická dokumentace a prezentace
    ├── wireguard_pki_mtls_projekt_dokumentace_prezentace.html
    └── wireguard_pki_mtls_dokumentace.tex
```

---

## ⚙️ Instalace a spuštění

### Prerekvizity
- Linux (Debian 12 / Ubuntu 24.04 LTS) s podporou WireGuardu v jádře
- `wireguard-tools`, `openssl`, `nginx`
- Python $\ge$ 3.10 (pro CA server doporučeno Python $\ge$ 3.12 a správce balíčků `uv`)

### 1. CA Server (`ca.jdu-spat.cz`)

```bash
cd caserver
uv sync
cp .env.example .env
# Nastavte heslo administrátora a URL webhooku VPN serveru (VPN_REVOKE_URL)
uv run uvicorn main:app --host 127.0.0.1 --port 8001
```

### 2. VPN Portál (`vpn.jdu-spat.cz`)

```bash
cd vpn-portal
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --host 127.0.0.1 --port 8000
```

> **Bezpečnostní poznámka:** Uživatel, pod kterým běží služba VPN portálu, by měl mít v `/etc/sudoers.d/wireguard-portal` povolen bez hesla **pouze** příkaz `/usr/bin/wg`.

### 3. Konfigurace Nginx (mTLS & CRL)

Do konfigurace virtuálního hosta pro `vpn.jdu-spat.cz` přidejte vynucení klientského certifikátu a ověřování vůči CRL seznamu:

```nginx
# Kořenový certifikát interní CA (stažený z https://ca.jdu-spat.cz/ca.crt)
ssl_client_certificate /etc/nginx/ssl/ca.crt;
ssl_verify_client on;

# Seznam revokovaných certifikátů (stažený z https://ca.jdu-spat.cz/crl.pem)
ssl_crl /etc/nginx/ssl/crl.pem;

location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-SSL-Client-Verify $ssl_client_verify;
    proxy_set_header X-SSL-Client-S-DN   $ssl_client_s_dn;
    proxy_set_header X-SSL-Client-Serial $ssl_client_serial;
}
```

---

## 🔌 REST API & Revokační Webhook

### Hlavní endpointy CA Serveru
| Metoda | Endpoint | Popis |
| :--- | :--- | :--- |
| `GET` | `/ca.crt` | Stažení veřejného kořenového certifikátu autority |
| `GET` | `/crl.pem` | Stažení aktuálního CRL seznamu (RFC 5280) |
| `POST` | `/api/certificates` | Vystavení nového uživatelského certifikátu |
| `GET` | `/api/certificates/{serial}/download` | Export certifikátu (`?format=p12\|pem\|cert\|key`) |
| `POST` | `/api/certificates/{serial}/revoke` | Revokace certifikátu, aktualizace CRL a odeslání webhooku |

### Payload revokačního webhooku (`POST /api/revoke-webhook`)
```json
{
  "serial_number": "1016",
  "serial": "1016",
  "status": "revoked",
  "revoked_at": "2026-12-01T19:45:00Z",
  "ca": "jdu-spat CA"
}
```

---

## 📊 Výkonnostní testování (`iperf3`)

Měření propustnosti bylo provedeno v izolovaném testbedu příkazem `iperf3 -c <IP> -t 10 -O 5 -P 1` (10 sekund čistého datového toku po vynechání úvodních 5 sekund fáze TCP slow-start):

| Scénář testu | Trasa | Sender | Receiver | Retr | Podíl kapacity |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **1. Přímé spojení bez tunelu** | `10.10.0.56` → `10.10.0.55` | 793 Mbits/s | **792 Mbits/s** | 0 | 100.0 % (Baseline) |
| **2. WireGuard (Privátní + Veřejný klíč)** | `10.98.0.1` → `10.98.0.2` | 659 Mbits/s | **659 Mbits/s** | 0 | ~83.1 % |
| **3. WireGuard + Preshared Key (PSK)** | `10.98.0.1` → `10.98.0.2` | 670 Mbits/s | **670 Mbits/s** | 1 | ~84.5 % |

**Závěr měření:** Šifrovaný tunel WireGuard dosahuje přibližně **84 %** propustnosti čisté linky (režie ~16 % je dána UDP zapouzdřením a šifrou ChaCha20-Poly1305). Přidání symetrického `PresharedKey` pro post-kvantovou odolnost nemá žádný negativní dopad na přenosovou rychlost.

---

## 📚 Reference

- **Donenfeld, J. A. (2017):** *WireGuard: Next Generation Kernel Network Tunnel*. NDSS Symposium.
- **RFC 5280:** *Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile*.
- **Dokumentace nástrojů:** [WireGuard](https://www.wireguard.com/), [FastAPI](https://fastapi.tiangolo.com/), [OpenSSL](https://www.openssl.org/), [Nginx](https://nginx.org/).