# CA Server pro firmu jdu-spat.cz

Lehký, moderní a snadno rozšiřitelný CA server (Certificate Authority) napsaný v Pythonu s využitím frameworku **FastAPI** a správce balíčků **uv**. Na backendu server využívá standardní systémový nástroj **OpenSSL** pro správu PKI, vydávání certifikátů, revokaci a generování CRL.

---

## 🚀 Hlavní funkce

1. **Zabezpečený přístup správce (Web & REST API)**:
   - Webové rozhraní chráněné heslem (podepsané HTTP-only session cookies).
   - REST API podporuje jak Session cookie, tak hlavičky `Authorization: Bearer <heslo>` nebo `X-Admin-Password: <heslo>`.
   - Výchozí heslo je `admin123` (lze libovolně změnit v konfiguraci).

2. **Automatická tvorba certifikátů pro uživatele (CN bez diakritiky)**:
   - Vytvoření certifikátu zadáním **Jména** a **Příjmení** (např. *Jiří Novák*).
   - **Common Name (CN)** je v certifikátu automaticky převeden **bez háčků a čárek** (např. `CN=Jiri Novak`), aby nedocházelo k poškození kódování v HTTP hlavičkách Nginxu (`$ssl_client_s_dn`) a WireGuardu.
   - Email je automaticky vygenerován ve formátu `jmeno.prijmeni@jdu-spat.cz` s ošetřením české diakritiky (např. `jiri.novak@jdu-spat.cz`), s možností manuální úpravy.
   - Certifikát obsahuje rozšíření pro mTLS autentizaci (`clientAuth`), ochranu emailu (`emailProtection`) a Subject Alternative Name (SAN `email:jmeno.prijmeni@jdu-spat.cz`).

3. **Export do PKCS#12 (`.p12`) pro Firefox i PEM (`.pem`)**:
   - **PKCS#12 (`.p12`)**: Formát určený pro přímý import do prohlížeče **Mozilla Firefox**, Windows Certificate Store i macOS Klíčenky. Obsahuje privátní klíč, uživatelský certifikát i kořenovou CA autoritu. Výchozí heslo archivu je prázdné (ve Firefoxu stačí při importu stisknout Enter).
   - **PEM (`.pem`)**: Export kompletního textového balíčku obsahujícího privátní klíč i certifikát pro skripty a WireGuard.
   - Možnost stažení i samostatného certifikátu (`.crt`) či privátního klíče (`.key`).

4. **Přehledné webové rozhraní**:
   - Přehledné statistiky (celkový počet, platné a revokované certifikáty).
   - Rychlé přepínání filtrů (*Všechny*, *Platné*, *Revokované*).
   - Fulltextové vyhledávání v reálném čase podle jména, emailu nebo sériového čísla.
   - Přímé odkazy pro stažení Root CA certifikátu (`ca.crt`) a veřejného CRL seznamu (`crl.pem`).

5. **Revokace certifikátů a automatické CRL**:
   - Revokace certifikátu jedním kliknutím ve webovém rozhraní nebo přes REST API.
   - Okamžitá aktualizace veřejného CRL souboru (`/crl.pem`) v souladu s RFC 5280.

6. **Automatický Webhook na VPN server (`vpn.jdu-spat.cz`)**:
   - Při revokaci certifikátu server automaticky odešle asynchronní HTTP POST request na `https://vpn.jdu-spat.cz/revoke` se sériovým číslem revokovaného certifikátu.
   - Pokud je VPN server dočasně offline, revokace a aktualizace CRL v CA proběhne úspěšně a výsledek doručení webhooku je přehledně zobrazen.

7. **Interaktivní API dokumentace**:
   - Plně interaktivní Swagger UI dostupné přímo na `/docs` a ReDoc na `/redoc`.

---

## 📁 Struktura projektu

```text
caserver/
├── pyproject.toml         # Konfigurace projektu pro uv a definice závislostí
├── .env.example           # Vzor konfigurace proměnných prostředí
├── config.py              # Konfigurace aplikace a načítání nastavení
├── ca_manager.py          # Wrapper nad systémovým OpenSSL (vydávání, revokace, CRL)
├── main.py                # FastAPI aplikace (Web UI, REST API, Webhook)
├── test_caserver.py       # Automatizované testy celého toku
├── templates/             # Jinja2 šablony webového rozhraní
│   ├── base.html          # Základní layout, navigace
│   ├── login.html         # Přihlašovací stránka pro admina
│   └── dashboard.html     # Dashboard, správa, filtry, tvorba a stahování
├── static/
│   └── style.css          # Responzivní moderní CSS styly (offline ready)
└── ca/                    # Úložiště CA (vytvoří se automaticky při prvním spuštění)
    ├── openssl.cnf        # Vygenerovaná OpenSSL konfigurace
    ├── ca.crt             # Veřejný kořenový certifikát
    ├── ca.key             # Privátní klíč kořenové CA
    ├── index.txt          # OpenSSL databáze vystavených/revokovaných certifikátů
    ├── serial             # Čítač sériových čísel
    ├── certs/             # Vystavené klientské certifikáty (.crt)
    ├── keys/              # Privátní klíče (.key)
    ├── bundles/           # Sloučené PEM balíčky (.pem: key + cert)
    └── crl/               # Vygenerovaný CRL seznam (crl.pem)
```

---

## 🛠 Požadavky a instalace

Server vyžaduje Python `>= 3.12`, nástroj **uv** a systémový **OpenSSL**.

### 1. Instalace závislostí

V adresáři `caserver` spusťte:

```bash
uv sync
```

### 2. Konfigurace (volitelné)

Vytvořte soubor `.env` (nebo upravte proměnné prostředí):

```bash
cp .env.example .env
```

Nastavitelné proměnné:
- `ADMIN_PASSWORD`: Heslo správce (výchozí: `admin123`)
- `PORT`: Síťový port serveru (výchozí: `7000`)
- `HOST`: Síťové rozhraní (výchozí: `0.0.0.0`)
- `VPN_REVOKE_URL`: URL adresa webhooku VPN serveru (výchozí: `https://vpn.jdu-spat.cz/revoke`)
- `CA_ORG`: Název organizace (výchozí: `jdu-spat.cz`)
- `DEFAULT_CERT_DAYS`: Výchozí platnost certifikátu ve dnech (výchozí: `365`)

---

## 🏃 Spuštění serveru

Server lze spustit libovolným z následujících způsobů:

### Přes CLI příkaz projektu:
```bash
uv run caserver
```

### Přímo přes Python:
```bash
uv run python main.py
```

### Nebo přímo přes uvicorn:
```bash
uv run uvicorn main:app --host 0.0.0.0 --port 7000 --reload
```

Po spuštění přejděte v prohlížeči na:
- **Webové rozhraní**: [http://localhost:7000](http://localhost:7000)
- **Swagger API dokumentace**: [http://localhost:7000/docs](http://localhost:7000/docs)

---

## 🧪 Spuštění testů

Server obsahuje kompletní integrační testovací sadu ověřující přihlašování, vystavení certifikátu, export PEM, revokaci, generování CRL a webhook:

```bash
uv run python test_caserver.py
```

---

## 🌐 Přehled REST API

| Metoda | Endpoint | Popis | Vyžaduje heslo? |
|---|---|---|---|
| `GET` | `/` | Webový dashboard se správou | Ano (Cookie) |
| `GET` | `/login` / `POST /login` | Přihlášení správce do webu | Ne / Ověřuje heslo |
| `GET` | `/ca.crt` | Stažení veřejného kořenového CA certifikátu | **Ne (Veřejné)** |
| `GET` | `/crl.pem` | Stažení veřejného CRL seznamu revokací | **Ne (Veřejné)** |
| `GET` | `/api/health` | Stav CA serveru a počty certifikátů | Ne |
| `POST` | `/api/auth/login` | Přihlášení a získání Bearer tokenu | Ne |
| `GET` | `/api/certificates` | Seznam certifikátů (`?status=valid\|revoked\|all`) | **Ano** |
| `POST` | `/api/certificates` | Vytvoření nového certifikátu | **Ano** |
| `GET` | `/api/certificates/{serial}` | Detail certifikátu | **Ano** |
| `GET` | `/api/certificates/{serial}/download` | Stažení souboru (`?format=pem\|p12\|cert\|key`) | **Ano** |
| `POST` | `/api/certificates/{serial}/revoke` | Revokace certifikátu + CRL + Webhook | **Ano** |

### Příklad vytvoření certifikátu přes `curl`:

```bash
curl -X POST http://localhost:7000/api/certificates \
  -H "Authorization: Bearer admin123" \
  -H "Content-Type: application/json" \
  -d '{
    "first_name": "Jiří",
    "last_name": "Novák",
    "days": 365
  }'
```

Odpověď obsahuje kompletní metadata (s `common_name="Jiri Novak"`) i text exportovatelného balíčku `pem` (privátní klíč + klientský certifikát).

### Příklad stažení PKCS#12 pro Firefox (`.p12`):

```bash
curl -O -J -H "Authorization: Bearer admin123" \
  "http://localhost:7000/api/certificates/1000/download?format=p12"
```

### Příklad stažení PEM balíčku:

```bash
curl -O -J -H "Authorization: Bearer admin123" \
  "http://localhost:7000/api/certificates/1000/download?format=pem"
```

### Příklad revokace certifikátu:

```bash
curl -X POST http://localhost:7000/api/certificates/1000/revoke \
  -H "Authorization: Bearer admin123" \
  -H "Content-Type: application/json" \
  -d '{"reason": "unspecified"}'
```

---

## 🔒 Integrace s Nginx a VPN (`vpn.jdu-spat.cz`)

### 1. Nginx ověřování mTLS a CRL
V Nginx konfiguraci reverzní proxy na serveru `vpn.jdu-spat.cz` stačí uvést cestu k Root CA a CRL:

```nginx
# Cesta ke kořenovému certifikátu staženému z CA serveru (/ca.crt)
ssl_client_certificate /data/custom_ssl/ca.cer;
ssl_verify_client on;

# Automatické ověřování revokovaných certifikátů přes CRL stažené z CA serveru (/crl.pem)
ssl_crl /data/custom_ssl/crl.pem;
```

### 2. Formát Webhook požadavku při revokaci
Při každé revokaci odešle CA server HTTP POST na nastavenou adresu `VPN_REVOKE_URL` (např. `https://vpn.jdu-spat.cz/revoke`) s tímto JSON tělem:

```json
{
  "serial_number": "1000",
  "serial": "1000",
  "status": "revoked",
  "revoked_at": "2026-10-23T13:20:00Z",
  "ca": "jdu-spat CA"
}
```

VPN server může na základě tohoto sériového čísla okamžitě odpojit daného uživatele (odpovídající `certId` v databázi `db.json`) z WireGuard rozhraní (`wg set wg0 peer <key> remove`).
