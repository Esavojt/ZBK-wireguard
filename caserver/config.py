import os
from pathlib import Path
from dotenv import load_dotenv
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent

# Automatické načtení souboru .env, pokud existuje
load_dotenv(BASE_DIR / ".env")

class Settings(BaseModel):
    # Admin authentication
    admin_password: str = os.getenv("ADMIN_PASSWORD", "admin123")
    secret_key: str = os.getenv("SECRET_KEY", "jdu-spat-secret-ca-key-change-in-production")
    
    # Server network settings
    host: str = os.getenv("HOST", "0.0.0.0")
    port: int = int(os.getenv("PORT", "7000"))
    
    # CA settings
    ca_dir: Path = Path(os.getenv("CA_DIR", str(BASE_DIR / "ca"))).resolve()
    ca_org: str = os.getenv("CA_ORG", "jdu-spat.cz")
    ca_country: str = os.getenv("CA_COUNTRY", "CZ")
    ca_common_name: str = os.getenv("CA_COMMON_NAME", "jdu-spat CA")
    ca_email: str = os.getenv("CA_EMAIL", "ca@jdu-spat.cz")
    ca_days: int = int(os.getenv("CA_DAYS", "3650"))  # 10 let
    default_cert_days: int = int(os.getenv("DEFAULT_CERT_DAYS", "365"))
    crl_days: int = int(os.getenv("CRL_DAYS", "30"))
    
    # OCSP Responder settings
    ocsp_url: str = os.getenv("OCSP_URL", f"http://localhost:{int(os.getenv('PORT', '7000'))}/ocsp")
    ocsp_ndays: int = int(os.getenv("OCSP_NDAYS", "7"))

    # VPN Server webhook for revocation
    vpn_revoke_url: str = os.getenv("VPN_REVOKE_URL", "https://vpn.jdu-spat.cz/revoke")
    vpn_webhook_secret: str = os.getenv("VPN_WEBHOOK_SECRET", "")
    vpn_webhook_timeout: float = float(os.getenv("VPN_WEBHOOK_TIMEOUT", "4.0"))

settings = Settings()
