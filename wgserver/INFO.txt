# 🛡️ WireGuard PKI & mTLS Management Portal

Webový portál a REST API napsané ve **FastAPI** pro dynamickou správu WireGuard peerů s autentizací přes klientské mTLS certifikáty a automatickou revokací peerů skrze CA webhook.

---

## 📑 Obsah
- [Architektura a Funkce](#-architektura-a-funkce)
- [Požadavky na systém](#-požadavky-na-systém)
- [Struktura Projektu](#-struktura-projektu)
- [Instalace a Nastavení](#-instalace-a-nastavení)
- [Konfigurace Prostředí (.env)](#-konfigurace-prostředí-env)
- [Nastavení Systemd Služby](#-nastavení-systemd-služby)
- [Konfigurace Nginx (Reverzní Proxy)](#-konfigurace-nginx-reverzní-proxy)
- [API Dokumentace](#-api-dokumentace)

---

## 🏗 Architektura a Funkce

1. **mTLS Autentizace uživatelů:**
   - Přístup k webovému rozhraní a správa peerů je zabezpečena klientskými SSL certifikáty předávanými skrze Nginx reverzní proxy.
2. **Správa WireGuard Peerů:**
   - Generování nových dvojic klíčů (`wg genkey`, `wg pubkey`).
   - Automatická alokace IP adres z rozsahu (včetně prevence konfliktů).
   - Dynamické přidávání a mazání peerů za chodu skrze `wg set wg0 peer ...`.
3. **Automatická Revokace přes CA Webhook:**
   - Endpoint `/api/revoke-webhook` přijímá notifikace z Certifikační Autority (CA).
   - Na základě sériového čísla certifikátu okamžitě odebere zasažené peery z rozhraní WireGuard i z databáze `db.json`.
4. **Resiliente & Bezpečné úložiště:**
   - Databáze peerů v JSON souboru chrněná atomickým zápisem a souborovými zámky (`filelock`).
   - Při startu aplikace dojde k vyčištění stavu v kernelu a kompletní resynchronizaci z `db.json`.

---

## 🖥 Požadavky na systém

* **OS:** Linux (Debian 11/12, Ubuntu 22.04/24.04 LTS doporučeno)
* **Python:** `>= 3.10`
* **Systémové balíčky:**
  - `wireguard` / `wireguard-tools` (příkaz `wg`)
  - `sudo` oprávnění pro uživatele, pod kterým běží aplikace (pro spouštění `sudo wg ...`)
  - `nginx` (jako reverzní proxy zajišťující mTLS terminated TLS)

---

## 📁 Struktura Projektu

```text
.
├── main.py              # Hlavní FastAPI aplikace, HTML Dashboard, API & Webhook
├── db.json              # Lokální databáze peerů (generuje se automaticky)
├── db.json.lock         # Souborový zámek pro atomické operace
├── .env                 # Konfigurační proměnné prostředí (SECRET, IP rozsahy...)
├── requirements.txt     # Python závislosti
└── README.md            # Tato dokumentace
