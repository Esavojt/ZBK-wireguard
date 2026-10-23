import json
import logging
import os
import re
import subprocess
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from config import settings

logger = logging.getLogger("ca_manager")


def slugify_to_ascii(s: str) -> str:
    """Odstraní diakritiku a převede na bezpečný ascii řetězec pro email/soubory."""
    normalized = unicodedata.normalize("NFKD", s.strip())
    ascii_bytes = normalized.encode("ASCII", "ignore")
    cleaned = ascii_bytes.decode("utf-8").lower()
    cleaned = re.sub(r"[^a-z0-9]+", "", cleaned)
    return cleaned


def remove_accents(s: str) -> str:
    """Odstraní diakritiku (háčky, čárky), zachová velikost písmen a mezery pro CN."""
    normalized = unicodedata.normalize("NFKD", s.strip())
    ascii_str = "".join(c for c in normalized if not unicodedata.combining(c))
    ascii_str = re.sub(r"[^\w\s\-\.]", "", ascii_str)
    return re.sub(r"\s+", " ", ascii_str).strip()


def generate_email_from_name(first_name: str, last_name: str, domain: str = "jdu-spat.cz") -> str:
    """Vygeneruje email ve formátu jmeno.prijmeni@jdu-spat.cz s odstraněním diakritiky."""
    fn = slugify_to_ascii(first_name)
    ln = slugify_to_ascii(last_name)
    if not fn and not ln:
        return f"user@{domain}"
    if not fn:
        return f"{ln}@{domain}"
    if not ln:
        return f"{fn}@{domain}"
    return f"{fn}.{ln}@{domain}"


class CAManager:
    def __init__(self, ca_dir: Optional[Path] = None):
        self.ca_dir = (ca_dir or settings.ca_dir).resolve()
        self.certs_dir = self.ca_dir / "certs"
        self.keys_dir = self.ca_dir / "keys"
        self.bundles_dir = self.ca_dir / "bundles"
        self.p12_dir = self.ca_dir / "p12"
        self.newcerts_dir = self.ca_dir / "newcerts"
        self.crl_dir = self.ca_dir / "crl"
        
        self.cnf_path = self.ca_dir / "openssl.cnf"
        self.ca_key_path = self.ca_dir / "ca.key"
        self.ca_crt_path = self.ca_dir / "ca.crt"
        self.index_path = self.ca_dir / "index.txt"
        self.index_attr_path = self.ca_dir / "index.txt.attr"
        self.serial_path = self.ca_dir / "serial"
        self.crlnumber_path = self.ca_dir / "crlnumber"
        self.crl_pem_path = self.crl_dir / "crl.pem"
        self.metadata_path = self.ca_dir / "metadata.json"
        
        self.ensure_ca()

    def _run_cmd(self, cmd: List[str], input_text: Optional[str] = None) -> str:
        """Spustí systémový příkaz (např. openssl) a vrátí standardní výstup."""
        res = subprocess.run(
            cmd,
            input=input_text.encode("utf-8") if input_text else None,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            err_msg = res.stderr.strip() or res.stdout.strip()
            logger.error(f"Příkaz selhal: {' '.join(cmd)}\nChyba: {err_msg}")
            raise RuntimeError(f"OpenSSL selhal: {err_msg}")
        return res.stdout

    def _generate_openssl_cnf(self) -> str:
        """Vygeneruje konfiguraci OpenSSL s absolutními cestami."""
        dir_str = str(self.ca_dir).replace("\\", "/")
        return f"""# OpenSSL CA Configuration pro {settings.ca_org}
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = {dir_str}
certs             = $dir/certs
crl_dir           = $dir/crl
new_certs_dir     = $dir/newcerts
database          = $dir/index.txt
serial            = $dir/serial
crlnumber         = $dir/crlnumber
crl               = $dir/crl/crl.pem
crl_extensions    = crl_ext
default_crl_days  = {settings.crl_days}
default_md        = sha256
preserve          = no
policy            = policy_loose
private_key       = $dir/ca.key
certificate       = $dir/ca.crt
copy_extensions   = copy

[ policy_loose ]
countryName             = optional
stateOrProvinceName     = optional
localityName            = optional
organizationName        = optional
organizationalUnitName  = optional
commonName              = supplied
emailAddress            = optional

[ req ]
default_bits        = 2048
distinguished_name  = req_distinguished_name
string_mask         = utf8only
default_md          = sha256
x509_extensions     = v3_ca

[ req_distinguished_name ]
countryName                     = Country Name (2 letter code)
stateOrProvinceName             = State or Province Name
localityName                    = Locality Name
organizationName                = Organization Name
organizationalUnitName          = Organizational Unit Name
commonName                      = Common Name
emailAddress                    = Email Address

[ v3_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:true
keyUsage = critical, digitalSignature, cRLSign, keyCertSign

[ usr_cert ]
basicConstraints = CA:FALSE
nsCertType = client, email
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, nonRepudiation, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth, emailProtection
authorityInfoAccess = OCSP;URI:{settings.ocsp_url}

[ crl_ext ]
authorityKeyIdentifier=keyid:always
"""

    def ensure_ca(self) -> None:
        """Inicializuje adresářovou strukturu a vytvoří kořenovou CA, pokud neexistuje."""
        for d in [self.ca_dir, self.certs_dir, self.keys_dir, self.bundles_dir, self.p12_dir, self.newcerts_dir, self.crl_dir]:
            d.mkdir(parents=True, exist_ok=True)

        if not self.index_path.exists():
            self.index_path.touch()

        if not self.index_attr_path.exists():
            self.index_attr_path.write_text("unique_subject = no\n", encoding="utf-8")

        if not self.serial_path.exists():
            self.serial_path.write_text("1000\n", encoding="utf-8")

        if not self.crlnumber_path.exists():
            self.crlnumber_path.write_text("1000\n", encoding="utf-8")

        if not self.metadata_path.exists():
            self._save_metadata({})

        # Zapíšeme konfiguraci OpenSSL
        self.cnf_path.write_text(self._generate_openssl_cnf(), encoding="utf-8")

        # Pokud kořenová CA neexistuje, vygenerujeme ji
        if not self.ca_key_path.exists() or not self.ca_crt_path.exists():
            logger.info("Vytvářím novou kořenovou CA autoritu pro jdu-spat.cz...")
            ca_subj = f"/C={settings.ca_country}/O={settings.ca_org}/CN={settings.ca_common_name}/emailAddress={settings.ca_email}"
            self._run_cmd([
                "openssl", "req",
                "-config", str(self.cnf_path),
                "-newkey", "rsa:4096",
                "-nodes",
                "-keyout", str(self.ca_key_path),
                "-x509",
                "-days", str(settings.ca_days),
                "-out", str(self.ca_crt_path),
                "-subj", ca_subj,
                "-extensions", "v3_ca",
            ])
            logger.info(f"Kořenová CA byla úspěšně vygenerována do {self.ca_crt_path}")

        # Pokud neexistuje CRL, vygenerujeme počáteční
        if not self.crl_pem_path.exists():
            self.generate_crl()

    def _load_metadata(self) -> Dict[str, Any]:
        """Načte doplňková metadata certifikátů."""
        if not self.metadata_path.exists():
            return {}
        try:
            with open(self.metadata_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def _save_metadata(self, data: Dict[str, Any]) -> None:
        """Uloží doplňková metadata certifikátů."""
        tmp = self.metadata_path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        tmp.replace(self.metadata_path)

    def generate_crl(self) -> str:
        """Vygeneruje/aktualizuje CRL soubor v PEM formátu a vrátí jeho obsah."""
        self._run_cmd([
            "openssl", "ca",
            "-config", str(self.cnf_path),
            "-batch",
            "-gencrl",
            "-out", str(self.crl_pem_path),
        ])
        return self.get_crl_pem()

    def get_crl_pem(self) -> str:
        """Vrátí textový obsah CRL."""
        if self.crl_pem_path.exists():
            return self.crl_pem_path.read_text(encoding="utf-8")
        return ""

    def get_ca_crt(self) -> str:
        """Vrátí textový obsah kořenového CA certifikátu."""
        if self.ca_crt_path.exists():
            return self.ca_crt_path.read_text(encoding="utf-8")
        return ""

    def process_ocsp_request(self, req_bytes: bytes) -> bytes:
        """
        Zpracuje binární DER OCSP požadavek a vrátí podepsanou binární DER OCSP odpověď.
        Využívá databázi index.txt a klíč CA autority.
        """
        if not req_bytes:
            raise ValueError("Prázdný OCSP požadavek.")

        temp_id = f"ocsp_{int(datetime.now().timestamp() * 1000)}"
        req_file = self.ca_dir / f"{temp_id}_req.der"
        resp_file = self.ca_dir / f"{temp_id}_resp.der"

        try:
            req_file.write_bytes(req_bytes)

            cmd = [
                "openssl", "ocsp",
                "-index", str(self.index_path),
                "-CA", str(self.ca_crt_path),
                "-rsigner", str(self.ca_crt_path),
                "-rkey", str(self.ca_key_path),
                "-reqin", str(req_file),
                "-respout", str(resp_file),
                "-ndays", str(settings.ocsp_ndays),
            ]
            self._run_cmd(cmd)

            if not resp_file.exists():
                raise RuntimeError("OpenSSL nevytvořil OCSP odpověď.")

            return resp_file.read_bytes()
        finally:
            for f in [req_file, resp_file]:
                if f.exists():
                    try:
                        f.unlink()
                    except Exception:
                        pass

    def check_certificate_ocsp(self, serial: str) -> Dict[str, Any]:
        """
        Ověří platnost daného certifikátu přes interní OCSP responder.
        Vrací strukturovaný výsledek (status: good / revoked / unknown, čas aktualizace).
        """
        serial = serial.strip().lower()
        crt_path = self.certs_dir / f"{serial}.crt"
        if not crt_path.exists():
            crt_path = self.newcerts_dir / f"{serial.upper()}.pem"
            if not crt_path.exists():
                crt_path = self.newcerts_dir / f"{serial}.pem"

        if not crt_path.exists():
            raise FileNotFoundError(f"Certifikát {serial} nebyl nalezen.")

        temp_id = f"ocsp_chk_{int(datetime.now().timestamp() * 1000)}"
        req_file = self.ca_dir / f"{temp_id}_req.der"
        resp_file = self.ca_dir / f"{temp_id}_resp.der"

        try:
            # 1. Vygenerujeme OCSP požadavek pro daný certifikát
            self._run_cmd([
                "openssl", "ocsp",
                "-issuer", str(self.ca_crt_path),
                "-cert", str(crt_path),
                "-reqout", str(req_file),
            ])

            # 2. Zpracujeme požadavek
            resp_bytes = self.process_ocsp_request(req_file.read_bytes())
            resp_file.write_bytes(resp_bytes)

            # 3. Parsujeme textovou odpověď
            out = self._run_cmd([
                "openssl", "ocsp",
                "-respin", str(resp_file),
                "-text",
                "-noverify",
            ])

            status = "unknown"
            this_update = ""
            next_update = ""
            reason = ""
            revocation_time = ""

            for line in out.splitlines():
                line_strip = line.strip()
                if line_strip.startswith("Cert Status:"):
                    status = line_strip.split(":", 1)[1].strip().lower()
                elif line_strip.startswith("This Update:"):
                    this_update = line_strip.split(":", 1)[1].strip()
                elif line_strip.startswith("Next Update:"):
                    next_update = line_strip.split(":", 1)[1].strip()
                elif line_strip.startswith("Reason:"):
                    reason = line_strip.split(":", 1)[1].strip()
                elif line_strip.startswith("Revocation Time:"):
                    revocation_time = line_strip.split(":", 1)[1].strip()

            return {
                "serial": serial,
                "status": status,  # "good", "revoked", "unknown"
                "is_valid": status == "good",
                "this_update": this_update,
                "next_update": next_update,
                "reason": reason if status == "revoked" else None,
                "revocation_time": revocation_time if status == "revoked" else None,
                "responder": settings.ca_common_name,
                "ocsp_url": settings.ocsp_url,
            }
        finally:
            for f in [req_file, resp_file]:
                if f.exists():
                    try:
                        f.unlink()
                    except Exception:
                        pass

    def create_certificate(
        self,
        first_name: str,
        last_name: str,
        email: Optional[str] = None,
        days: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Vytvoří nový uživatelský certifikát:
        - vygeneruje soukromý klíč
        - vygeneruje CSR se SAN
        - podepíše certifikát pomocí CA
        - vytvoří exportovatelný PEM balíček (key + cert)
        """
        first_name = first_name.strip()
        last_name = last_name.strip()
        if not first_name or not last_name:
            raise ValueError("Jméno i Příjmení jsou povinné údaje.")

        # Odstranění diakritiky (háčků a čárek) z CN, aby nedocházelo k rozbití formátu a hlaviček
        clean_first = remove_accents(first_name)
        clean_last = remove_accents(last_name)
        common_name = f"{clean_first} {clean_last}".strip()
        if not common_name:
            common_name = f"{slugify_to_ascii(first_name)} {slugify_to_ascii(last_name)}".strip() or "User"

        email = (email or "").strip()
        if not email:
            email = generate_email_from_name(first_name, last_name, domain=settings.ca_org)
        elif not email.endswith(f"@{settings.ca_org}"):
            # Uživatel může zadat jen jméno.příjmení nebo jinou část, doplníme doménu pokud chybí @
            if "@" not in email:
                email = f"{email}@{settings.ca_org}"

        valid_days = days if days and days > 0 else settings.default_cert_days

        # Dočasné cesty
        temp_id = f"tmp_{int(datetime.now().timestamp() * 1000)}"
        temp_key = self.keys_dir / f"{temp_id}.key"
        temp_csr = self.ca_dir / f"{temp_id}.csr"
        temp_crt = self.certs_dir / f"{temp_id}.crt"

        try:
            # 1. Vygenerování klientského klíče a CSR se SAN
            subject = f"/C={settings.ca_country}/O={settings.ca_org}/CN={common_name}/emailAddress={email}"
            san_ext = f"subjectAltName=email:{email}"
            
            self._run_cmd([
                "openssl", "req",
                "-new",
                "-newkey", "rsa:2048",
                "-nodes",
                "-keyout", str(temp_key),
                "-out", str(temp_csr),
                "-subj", subject,
                "-addext", san_ext,
                "-config", str(self.cnf_path),
            ])

            # 2. Podpis certifikátu přes openssl ca
            self._run_cmd([
                "openssl", "ca",
                "-config", str(self.cnf_path),
                "-batch",
                "-extensions", "usr_cert",
                "-days", str(valid_days),
                "-in", str(temp_csr),
                "-out", str(temp_crt),
            ])

            # 3. Získání sériového čísla z vygenerovaného certifikátu
            serial_raw = self._run_cmd([
                "openssl", "x509",
                "-in", str(temp_crt),
                "-noout",
                "-serial",
            ])
            # formát např. "serial=1000"
            serial = serial_raw.split("=")[-1].strip().lower()

            # 4. Získání platnosti certifikátu
            dates_raw = self._run_cmd([
                "openssl", "x509",
                "-in", str(temp_crt),
                "-noout",
                "-startdate",
                "-enddate",
                "-dateopt", "iso_8601",
            ])
            valid_from = ""
            valid_to = ""
            for line in dates_raw.splitlines():
                if line.startswith("notBefore="):
                    valid_from = line.split("=", 1)[1].strip()
                elif line.startswith("notAfter="):
                    valid_to = line.split("=", 1)[1].strip()

            # 5. Přejmenování na trvalé soubory podle sériového čísla
            final_key_path = self.keys_dir / f"{serial}.key"
            final_crt_path = self.certs_dir / f"{serial}.crt"
            final_bundle_path = self.bundles_dir / f"{serial}.pem"

            temp_key.replace(final_key_path)
            temp_crt.replace(final_crt_path)

            # Vytvoření exportního PEM balíčku (klíč + certifikát)
            key_content = final_key_path.read_text(encoding="utf-8")
            crt_content = final_crt_path.read_text(encoding="utf-8")
            pem_bundle = (
                f"# jdu-spat.cz Client PEM Bundle (Private Key + Certificate)\n"
                f"# Uživatelské jméno (CN): {common_name}\n"
                f"# Původní jméno: {first_name} {last_name}\n"
                f"# Email: {email}\n"
                f"# Sériové číslo: {serial}\n"
                f"# Vystaveno: {valid_from} do {valid_to}\n\n"
                f"{key_content}\n"
                f"{crt_content}\n"
            )
            final_bundle_path.write_text(pem_bundle, encoding="utf-8")

            # 6. Vytvoření výchozího PKCS#12 (.p12) balíčku pro Firefox a webové prohlížeče
            self.generate_pkcs12(serial, password="")

            # 7. Uložení metadat do metadata.json
            metadata = self._load_metadata()
            bundle_filename = f"{slugify_to_ascii(first_name)}_{slugify_to_ascii(last_name)}_{serial}.pem"
            p12_filename = f"{slugify_to_ascii(first_name)}_{slugify_to_ascii(last_name)}_{serial}.p12"
            cert_meta = {
                "serial": serial,
                "first_name": first_name,
                "last_name": last_name,
                "common_name": common_name,
                "email": email,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "valid_from": valid_from,
                "valid_to": valid_to,
                "status": "VALID",
                "revoked_at": None,
                "revocation_reason": None,
                "bundle_filename": bundle_filename,
                "p12_filename": p12_filename,
            }
            metadata[serial] = cert_meta
            self._save_metadata(metadata)

            return {
                **cert_meta,
                "pem": pem_bundle,
                "crt": crt_content,
                "key": key_content,
            }

        finally:
            # Úklid dočasných souborů
            for f in [temp_csr, temp_crt, temp_key]:
                if f.exists():
                    try:
                        f.unlink()
                    except Exception:
                        pass

    def generate_pkcs12(self, serial: str, password: str = "") -> bytes:
        """
        Vygeneruje PKCS#12 (.p12) archiv pro Firefox a další prohlížeče.
        Obsahuje klientský privátní klíč, certifikát a řetězec kořenové CA.
        """
        serial = serial.strip().lower()
        key_path = self.keys_dir / f"{serial}.key"
        crt_path = self.certs_dir / f"{serial}.crt"
        if not key_path.exists() or not crt_path.exists():
            raise FileNotFoundError(f"Klíč nebo certifikát pro sériové číslo {serial} nebyl nalezen.")

        metadata = self._load_metadata()
        cert_meta = metadata.get(serial, {})
        common_name = cert_meta.get("common_name", serial)
        friendly_name = f"{common_name} (jdu-spat.cz)"

        p12_temp = self.p12_dir / f"{serial}_temp.p12"
        passout_arg = f"pass:{password}" if password else "pass:"

        try:
            cmd = [
                "openssl", "pkcs12", "-export",
                "-inkey", str(key_path),
                "-in", str(crt_path),
                "-certfile", str(self.ca_crt_path),
                "-name", friendly_name,
                "-out", str(p12_temp),
                "-passout", passout_arg,
            ]
            self._run_cmd(cmd)
            p12_bytes = p12_temp.read_bytes()

            # Pokud je heslo prázdné (výchozí), uložíme jako stálý soubor {serial}.p12
            if not password:
                default_p12 = self.p12_dir / f"{serial}.p12"
                p12_temp.replace(default_p12)
            else:
                p12_temp.unlink(missing_ok=True)

            return p12_bytes
        finally:
            if p12_temp.exists():
                try:
                    p12_temp.unlink()
                except Exception:
                    pass

    def revoke_certificate(self, serial: str, reason: str = "unspecified") -> Dict[str, Any]:
        """
        Revokuje certifikát podle sériového čísla:
        - zavolá openssl ca -revoke
        - aktualizuje CRL
        - uloží revokovaný stav do metadata.json
        """
        serial = serial.strip().lower()
        
        # Hledáme soubor certifikátu v certs/ nebo newcerts/
        cert_path = self.certs_dir / f"{serial}.crt"
        if not cert_path.exists():
            # Zkusíme s velkými písmeny nebo v newcerts
            cert_path = self.newcerts_dir / f"{serial.upper()}.pem"
            if not cert_path.exists():
                cert_path = self.newcerts_dir / f"{serial}.pem"
        
        if not cert_path.exists():
            raise FileNotFoundError(f"Certifikát se sériovým číslem {serial} nebyl nalezen.")

        # 1. OpenSSL revoke
        self._run_cmd([
            "openssl", "ca",
            "-config", str(self.cnf_path),
            "-batch",
            "-revoke", str(cert_path),
            "-crl_reason", reason,
        ])

        # 2. Vygenerování nového CRL
        self.generate_crl()

        # 3. Aktualizace v metadata.json
        metadata = self._load_metadata()
        revoked_at_iso = datetime.now(timezone.utc).isoformat()
        if serial in metadata:
            metadata[serial]["status"] = "REVOKED"
            metadata[serial]["revoked_at"] = revoked_at_iso
            metadata[serial]["revocation_reason"] = reason
            self._save_metadata(metadata)
            meta_res = metadata[serial]
        else:
            meta_res = {
                "serial": serial,
                "status": "REVOKED",
                "revoked_at": revoked_at_iso,
                "revocation_reason": reason,
            }

        return meta_res

    def list_certificates(self) -> List[Dict[str, Any]]:
        """
        Vrátí seznam všech certifikátů sloučením údajů z index.txt a metadata.json.
        """
        metadata = self._load_metadata()
        certs_map: Dict[str, Dict[str, Any]] = {}

        # 1. Načteme všechny z metadata.json
        for s, item in metadata.items():
            certs_map[s.lower()] = dict(item)

        # 2. Přečteme oficiální stav z index.txt
        # Formát index.txt:
        # V   271023130817Z          1000    unknown /C=CZ/O=jdu-spat.cz/CN=Jan Novak/emailAddress=jan.novak@jdu-spat.cz
        # R   271023130817Z 261023.. 1000    unknown /C=CZ/O=jdu-spat.cz/CN=Jan Novak/emailAddress=jan.novak@jdu-spat.cz
        if self.index_path.exists():
            for line in self.index_path.read_text(encoding="utf-8").splitlines():
                parts = line.split("\t")
                if len(parts) >= 5:
                    status_code = parts[0]
                    serial = parts[3].strip().lower()
                    dn = parts[-1].strip()

                    status = "VALID" if status_code == "V" else ("REVOKED" if status_code == "R" else "EXPIRED")

                    if serial not in certs_map:
                        # Certifikát byl vystaven ručně mimo web UI
                        cn = ""
                        email = ""
                        if "/CN=" in dn:
                            cn = dn.split("/CN=")[1].split("/")[0]
                        if "/emailAddress=" in dn:
                            email = dn.split("/emailAddress=")[1].split("/")[0]

                        certs_map[serial] = {
                            "serial": serial,
                            "first_name": cn.split(" ")[0] if cn else "Neznámý",
                            "last_name": " ".join(cn.split(" ")[1:]) if " " in cn else "",
                            "common_name": cn or "Neznámý",
                            "email": email or f"{serial}@jdu-spat.cz",
                            "created_at": None,
                            "valid_from": None,
                            "valid_to": None,
                            "status": status,
                            "revoked_at": None,
                            "revocation_reason": None,
                            "bundle_filename": f"cert_{serial}.pem",
                        }
                    else:
                        certs_map[serial]["status"] = status

        # Seřadíme sestupně podle sériového čísla (nejnovější nahoře)
        result = list(certs_map.values())
        result.sort(key=lambda x: str(x.get("serial", "")), reverse=True)
        return result

    def get_certificate(self, serial: str) -> Optional[Dict[str, Any]]:
        """Vrátí detail certifikátu včetně obsahu PEM balíčku, certifikátu a klíče."""
        serial = serial.strip().lower()
        certs = {c["serial"]: c for c in self.list_certificates()}
        cert = certs.get(serial)
        if not cert:
            return None

        bundle_path = self.bundles_dir / f"{serial}.pem"
        crt_path = self.certs_dir / f"{serial}.crt"
        key_path = self.keys_dir / f"{serial}.key"
        p12_path = self.p12_dir / f"{serial}.p12"
        p12_filename = cert.get("p12_filename") or f"{serial}.p12"

        pem_content = bundle_path.read_text(encoding="utf-8") if bundle_path.exists() else ""
        crt_content = crt_path.read_text(encoding="utf-8") if crt_path.exists() else ""
        key_content = key_path.read_text(encoding="utf-8") if key_path.exists() else ""

        return {
            **cert,
            "pem": pem_content,
            "crt": crt_content,
            "key": key_content,
            "bundle_path": str(bundle_path),
            "crt_path": str(crt_path),
            "key_path": str(key_path),
            "p12_path": str(p12_path),
            "p12_filename": p12_filename,
            "p12_exists": p12_path.exists(),
        }
