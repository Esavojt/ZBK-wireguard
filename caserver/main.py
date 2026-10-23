import base64
import logging
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

import httpx
import uvicorn
from fastapi import (
    Depends,
    FastAPI,
    Form,
    HTTPException,
    Header,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel, EmailStr, Field

from ca_manager import CAManager, generate_email_from_name
from config import BASE_DIR, settings

# Nastavení logování
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("caserver")

# Správce CA
ca_mgr = CAManager()

# Inicializace FastAPI
app = FastAPI(
    title="jdu-spat.cz CA Server & PKI API",
    description="Lehký CA server pro správu, tvorbu a revokaci klientských certifikátů a CRL pro firmu jdu-spat.cz",
    version="1.0.0",
)

# Statické soubory a šablony
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Serializer pro podepisování session cookie
session_serializer = URLSafeTimedSerializer(settings.secret_key, salt="ca-session")
COOKIE_NAME = "ca_admin_session"
COOKIE_MAX_AGE = 86400 * 7  # 7 dní


# --- AUTENTIZACE ---

def create_session_token() -> str:
    return session_serializer.dumps({"user": "admin", "ts": datetime.now(timezone.utc).isoformat()})

def is_valid_session(token: Optional[str]) -> bool:
    if not token:
        return False
    try:
        data = session_serializer.loads(token, max_age=COOKIE_MAX_AGE)
        return data.get("user") == "admin"
    except (BadSignature, SignatureExpired):
        return False

def get_current_admin(
    request: Request,
    authorization: Optional[str] = Header(None),
    x_admin_password: Optional[str] = Header(None),
) -> bool:
    """
    Ověří přihlášení administrátora:
    1. Z cookie ca_admin_session (web)
    2. Z hlavičky Authorization: Bearer <password> (API)
    3. Z hlavičky X-Admin-Password: <password> (API)
    """
    # 1. Zkontroluj session cookie
    cookie_token = request.cookies.get(COOKIE_NAME)
    if is_valid_session(cookie_token):
        return True

    # 2. Zkontroluj X-Admin-Password
    if x_admin_password and x_admin_password == settings.admin_password:
        return True

    # 3. Zkontroluj Authorization Bearer
    if authorization:
        parts = authorization.split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token = parts[1]
            if token == settings.admin_password or is_valid_session(token):
                return True

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Neautorizovaný přístup. Zadejte platné administrátorské heslo.",
        headers={"WWW-Authenticate": "Bearer"},
    )

def is_web_authenticated(request: Request) -> bool:
    return is_valid_session(request.cookies.get(COOKIE_NAME))


# --- PYDANTIC MODELY PRO REST API ---

class LoginRequest(BaseModel):
    password: str = Field(..., description="Administrátorské heslo")

class CreateCertRequest(BaseModel):
    first_name: str = Field(..., description="Jméno uživatele, např. Jan")
    last_name: str = Field(..., description="Příjmení uživatele, např. Novák")
    email: Optional[str] = Field(None, description="Volitelný email (pokud není zadán, automaticky jmeno.prijmeni@jdu-spat.cz)")
    days: Optional[int] = Field(365, ge=1, le=3650, description="Doba platnosti ve dnech")

class RevokeCertRequest(BaseModel):
    reason: Optional[str] = Field("unspecified", description="Důvod revokace (unspecified, keyCompromise, ...)")

class CertResponse(BaseModel):
    serial: str
    first_name: str
    last_name: str
    common_name: str
    email: str
    created_at: Optional[str] = None
    valid_from: Optional[str] = None
    valid_to: Optional[str] = None
    status: str
    revoked_at: Optional[str] = None
    revocation_reason: Optional[str] = None
    bundle_filename: Optional[str] = None
    p12_filename: Optional[str] = None


# --- POMOCNÉ FUNKCE PRO WEBHOOK ---

async def notify_vpn_server(serial: str) -> Dict[str, Any]:
    """
    Odešle HTTP POST request na VPN server vpn.jdu-spat.cz se sériovým číslem revokovaného certifikátu.
    """
    vpn_url = settings.vpn_revoke_url
    payload = {
        "serial_number": serial,
        "serial": serial,
        "status": "revoked",
        "revoked_at": datetime.now(timezone.utc).isoformat(),
        "ca": settings.ca_common_name,
    }
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "jdu-spat-ca/1.0",
    }
    if settings.vpn_webhook_secret:
        headers["X-Webhook-Secret"] = settings.vpn_webhook_secret

    logger.info(f"Odesílám webhook na VPN server {vpn_url} pro serial={serial}...")
    try:
        async with httpx.AsyncClient(timeout=settings.vpn_webhook_timeout, verify=False) as client:
            resp = await client.post(vpn_url, json=payload, headers=headers)
            is_ok = resp.is_success
            logger.info(f"VPN Webhook odpověď: HTTP {resp.status_code}")
            return {
                "success": is_ok,
                "status_code": resp.status_code,
                "url": vpn_url,
                "response": resp.text[:200],
            }
    except Exception as e:
        logger.warning(f"VPN Webhook na {vpn_url} selhal (VPN server může být offline/nedostupný): {e}")
        return {
            "success": False,
            "status_code": None,
            "url": vpn_url,
            "error": str(e),
        }


# --- VEŘEJNÉ ENDPOINTY (BEZ HESLA) ---

@app.get("/crl.pem", response_class=PlainTextResponse, tags=["Veřejné CA zdroje"])
@app.get("/crl", response_class=PlainTextResponse, tags=["Veřejné CA zdroje"])
def get_public_crl():
    """Vrátí veřejný CRL soubor v PEM formátu pro ověřování platnosti certifikátů např. v Nginxu."""
    crl_content = ca_mgr.get_crl_pem()
    if not crl_content:
        raise HTTPException(status_code=404, detail="CRL soubor nebyl nalezen.")
    return Response(
        content=crl_content,
        media_type="application/x-pkcs7-crl",
        headers={"Content-Disposition": "inline; filename=crl.pem"},
    )

@app.get("/ca.crt", response_class=PlainTextResponse, tags=["Veřejné CA zdroje"])
def get_public_ca_crt():
    """Vrátí veřejný kořenový certifikát CA autority jdu-spat.cz."""
    crt_content = ca_mgr.get_ca_crt()
    if not crt_content:
        raise HTTPException(status_code=404, detail="Kořenový CA certifikát nebyl nalezen.")
    return Response(
        content=crt_content,
        media_type="application/x-x509-ca-cert",
        headers={"Content-Disposition": "attachment; filename=ca.crt"},
    )

@app.get("/api/health", tags=["Systém"])
def health_check():
    """Stav CA serveru a počty certifikátů."""
    certs = ca_mgr.list_certificates()
    return {
        "status": "healthy",
        "ca_name": settings.ca_common_name,
        "ca_org": settings.ca_org,
        "ocsp_responder_url": settings.ocsp_url,
        "total_certificates": len(certs),
        "valid_certificates": sum(1 for c in certs if c.get("status") == "VALID"),
        "revoked_certificates": sum(1 for c in certs if c.get("status") == "REVOKED"),
    }


# --- OCSP RESPONDER (RFC 6960) ---

@app.post("/ocsp", tags=["OCSP Responder"])
async def ocsp_responder_post(request: Request):
    """
    RFC 6960 Online Certificate Status Protocol (OCSP) Responder endpoint (HTTP POST).
    Přijímá binární DER požadavek (application/ocsp-request) a vrací binární DER odpověď (application/ocsp-response).
    """
    req_bytes = await request.body()
    if not req_bytes:
        raise HTTPException(status_code=400, detail="Prázdné tělo OCSP požadavku.")
    try:
        resp_bytes = ca_mgr.process_ocsp_request(req_bytes)
        return Response(content=resp_bytes, media_type="application/ocsp-response")
    except Exception as e:
        logger.error(f"Chyba při zpracování OCSP požadavku: {e}")
        raise HTTPException(status_code=500, detail=f"Chyba OCSP responderu: {str(e)}")

@app.get("/ocsp", tags=["OCSP Responder"])
async def ocsp_responder_info():
    """Informace o běžícím OCSP responderu."""
    return {
        "service": "Online Certificate Status Protocol (OCSP) Responder",
        "status": "online",
        "ca": settings.ca_common_name,
        "org": settings.ca_org,
        "ocsp_url": settings.ocsp_url,
        "standard": "RFC 6960",
        "usage": "POST /ocsp s tělem typu application/ocsp-request nebo GET /ocsp/{base64_encoded_request}",
    }

@app.get("/ocsp/{b64_request:path}", tags=["OCSP Responder"])
async def ocsp_responder_get(b64_request: str):
    """
    RFC 6960 OCSP Responder endpoint (HTTP GET s URL-encoded base64 DER).
    """
    try:
        unquoted = urllib.parse.unquote(b64_request)
        padding = len(unquoted) % 4
        if padding:
            unquoted += "=" * (4 - padding)
        req_bytes = base64.b64decode(unquoted)
        resp_bytes = ca_mgr.process_ocsp_request(req_bytes)
        return Response(content=resp_bytes, media_type="application/ocsp-response")
    except Exception as e:
        logger.error(f"Chyba při zpracování GET OCSP požadavku: {e}")
        raise HTTPException(status_code=400, detail=f"Neplatný GET OCSP požadavek: {str(e)}")


# --- WEBOVÉ ROZHRANÍ (HTML DASHBOARD) ---

@app.get("/login", response_class=HTMLResponse, tags=["Webové rozhraní"])
def login_page(request: Request):
    """Zobrazí přihlašovací formulář administrátora."""
    if is_web_authenticated(request):
        return RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"is_authenticated": False},
    )

@app.post("/login", tags=["Webové rozhraní"])
def login_action(request: Request, password: str = Form(...)):
    """Ověří administrátorské heslo a nastaví session cookie."""
    if password == settings.admin_password:
        response = RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
        token = create_session_token()
        response.set_cookie(
            key=COOKIE_NAME,
            value=token,
            max_age=COOKIE_MAX_AGE,
            httponly=True,
            samesite="lax",
        )
        return response
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": "Zadané administrátorské heslo je nesprávné.", "is_authenticated": False},
        status_code=status.HTTP_401_UNAUTHORIZED,
    )

@app.post("/logout", tags=["Webové rozhraní"])
@app.get("/logout", tags=["Webové rozhraní"])
def logout_action():
    """Odhlásí správce a smaže cookie."""
    response = RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    response.delete_cookie(COOKIE_NAME)
    return response

@app.get("/", response_class=HTMLResponse, tags=["Webové rozhraní"])
def dashboard_page(
    request: Request,
    created: Optional[str] = None,
    revoked: Optional[str] = None,
    webhook_ok: Optional[str] = None,
    webhook_code: Optional[str] = None,
    webhook_err: Optional[str] = None,
    error: Optional[str] = None,
):
    """Hlavní webový dashboard se správou certifikátů."""
    if not is_web_authenticated(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    certs = ca_mgr.list_certificates()
    valid_count = sum(1 for c in certs if c.get("status") == "VALID")
    revoked_count = sum(1 for c in certs if c.get("status") == "REVOKED")

    success_msg = None
    new_cert = None
    if created:
        new_cert = ca_mgr.get_certificate(created)
        if new_cert:
            success_msg = f"Certifikát pro uživatele {new_cert['common_name']} byl úspěšně vygenerován!"

    revoke_msg = None
    webhook_info = None
    if revoked:
        revoke_msg = f"Certifikát se sériovým číslem {revoked} byl úspěšně revokován a zapsán do CRL."
        if webhook_ok == "1":
            webhook_info = {"success": True, "status_code": webhook_code or "200"}
        elif webhook_err:
            webhook_info = {"success": False, "error": webhook_err}

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "is_authenticated": True,
            "certs": certs,
            "valid_count": valid_count,
            "revoked_count": revoked_count,
            "success_msg": success_msg,
            "new_cert": new_cert,
            "revoke_msg": revoke_msg,
            "webhook_info": webhook_info,
            "error_msg": error,
        },
    )

@app.post("/web/certificates", tags=["Webové rozhraní"])
def web_create_certificate(
    request: Request,
    first_name: str = Form(...),
    last_name: str = Form(...),
    email: Optional[str] = Form(None),
    days: int = Form(365),
):
    """Zpracuje formulář pro vytvoření nového certifikátu z webového rozhraní."""
    if not is_web_authenticated(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    try:
        cert_info = ca_mgr.create_certificate(
            first_name=first_name,
            last_name=last_name,
            email=email,
            days=days,
        )
        serial = cert_info["serial"]
        return RedirectResponse(url=f"/?created={serial}", status_code=status.HTTP_303_SEE_OTHER)
    except Exception as e:
        logger.error(f"Chyba při tvorbě certifikátu: {e}")
        return RedirectResponse(url=f"/?error={str(e)}", status_code=status.HTTP_303_SEE_OTHER)

@app.post("/web/certificates/{serial}/revoke", tags=["Webové rozhraní"])
async def web_revoke_certificate(request: Request, serial: str):
    """Zpracuje požadavek na revokaci z webového rozhraní a odešle webhook na VPN."""
    if not is_web_authenticated(request):
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)

    try:
        ca_mgr.revoke_certificate(serial, reason="unspecified")
        webhook_res = await notify_vpn_server(serial)

        params = f"revoked={serial}"
        if webhook_res.get("success"):
            params += f"&webhook_ok=1&webhook_code={webhook_res.get('status_code', 200)}"
        else:
            err_msg = webhook_res.get("error", "Nedostupný")
            params += f"&webhook_ok=0&webhook_err={err_msg}"

        return RedirectResponse(url=f"/?{params}", status_code=status.HTTP_303_SEE_OTHER)
    except Exception as e:
        logger.error(f"Chyba při revokaci certifikátu {serial}: {e}")
        return RedirectResponse(url=f"/?error={str(e)}", status_code=status.HTTP_303_SEE_OTHER)


# --- REST API ENDPOINTY ---

@app.post("/api/auth/login", tags=["REST API - Autentizace"])
def api_login(req: LoginRequest):
    """API endpoint pro získání bearer tokenu pomocí hesla administrátora."""
    if req.password != settings.admin_password:
        raise HTTPException(status_code=401, detail="Nesprávné administrátorské heslo.")
    token = create_session_token()
    return {"success": True, "token": token, "token_type": "bearer"}

@app.get("/api/certificates", response_model=List[CertResponse], tags=["REST API - Certifikáty"])
def api_list_certificates(
    status_filter: Optional[Literal["all", "valid", "revoked"]] = Query("all", alias="status"),
    _: bool = Depends(get_current_admin),
):
    """Vrátí seznam všech certifikátů s možností filtrace (all, valid, revoked)."""
    certs = ca_mgr.list_certificates()
    if status_filter == "valid":
        return [c for c in certs if c.get("status") == "VALID"]
    elif status_filter == "revoked":
        return [c for c in certs if c.get("status") == "REVOKED"]
    return certs

@app.post("/api/certificates", tags=["REST API - Certifikáty"])
def api_create_certificate(
    req: CreateCertRequest,
    _: bool = Depends(get_current_admin),
):
    """
    Vytvoří nový uživatelský certifikát pro Jméno a Příjmení.
    Pokud není zadán email, automaticky se vygeneruje ve formátu jmeno.prijmeni@jdu-spat.cz bez diakritiky.
    Vrací kompletní data včetně PEM balíčku (klíč + certifikát).
    """
    try:
        cert_data = ca_mgr.create_certificate(
            first_name=req.first_name,
            last_name=req.last_name,
            email=req.email,
            days=req.days,
        )
        return {
            "success": True,
            "message": f"Certifikát pro {cert_data['common_name']} byl úspěšně vystaven.",
            "certificate": cert_data,
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/certificates/{serial}", tags=["REST API - Certifikáty"])
def api_get_certificate(
    serial: str,
    _: bool = Depends(get_current_admin),
):
    """Vrátí kompletní detail daného certifikátu včetně PEM textu."""
    cert = ca_mgr.get_certificate(serial)
    if not cert:
        raise HTTPException(status_code=404, detail=f"Certifikát se sériovým číslem {serial} nebyl nalezen.")
    return cert

@app.get("/api/certificates/{serial}/download", tags=["REST API - Certifikáty"])
def api_download_certificate(
    serial: str,
    format: Literal["pem", "p12", "cert", "key"] = Query("pem", description="Formát souboru: pem (klíč+cert), p12 (PKCS#12 pro Firefox), cert (.crt), key (.key)"),
    password: Optional[str] = Query("", description="Heslo pro PKCS#12 archiv (výchozí: bez hesla)"),
    _: bool = Depends(get_current_admin),
):
    """
    Stáhne certifikát ve vybraném formátu:
    - pem: sloučený PEM balíček obsahující privátní klíč i certifikát (výchozí)
    - p12: PKCS#12 archiv pro Firefox a systémové úložiště certifikátů (včetně CA řetězce)
    - cert: samotný veřejný certifikát (.crt)
    - key: samotný privátní klíč (.key)
    """
    cert = ca_mgr.get_certificate(serial)
    if not cert:
        raise HTTPException(status_code=404, detail="Certifikát nebyl nalezen.")

    if format == "pem":
        content = cert["pem"]
        filename = cert.get("bundle_filename") or f"{serial}.pem"
        media_type = "application/x-pem-file"
    elif format == "p12":
        try:
            content = ca_mgr.generate_pkcs12(serial, password=password or "")
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Chyba při generování PKCS#12: {str(e)}")
        filename = cert.get("p12_filename") or f"{serial}.p12"
        media_type = "application/x-pkcs12"
    elif format == "cert":
        content = cert["crt"]
        filename = f"{serial}.crt"
        media_type = "application/x-x509-ca-cert"
    elif format == "key":
        content = cert["key"]
        filename = f"{serial}.key"
        media_type = "application/pkcs8"
    else:
        raise HTTPException(status_code=400, detail="Neplatný formát.")

    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )

@app.get("/api/certificates/{serial}/ocsp", tags=["REST API - Certifikáty"])
def api_check_certificate_ocsp(
    serial: str,
    _: bool = Depends(get_current_admin),
):
    """
    Ověří platnost certifikátu v reálném čase přes interní OCSP responder.
    Vrací detailní stav (good / revoked / unknown), platnost OCSP odpovědi a důvod revokace.
    """
    try:
        result = ca_mgr.check_certificate_ocsp(serial)
        return result
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Chyba při OCSP ověřování: {str(e)}")

@app.post("/api/certificates/{serial}/revoke", tags=["REST API - Certifikáty"])
async def api_revoke_certificate(
    serial: str,
    req: Optional[RevokeCertRequest] = None,
    _: bool = Depends(get_current_admin),
):
    """
    Revokuje certifikát se zadaným sériovým číslem:
    1. Provede revokaci v OpenSSL databázi (openssl ca -revoke).
    2. Vygeneruje aktualizovaný veřejný CRL soubor (openssl ca -gencrl).
    3. Odešle HTTP POST notifikaci na VPN server vpn.jdu-spat.cz se sériovým číslem revokovaného certifikátu.
    """
    reason = req.reason if req else "unspecified"
    try:
        revocation_meta = ca_mgr.revoke_certificate(serial, reason=reason)
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Chyba při revokaci v OpenSSL: {str(e)}")

    # Odeslání webhooku na VPN server
    webhook_res = await notify_vpn_server(serial)

    return {
        "success": True,
        "message": f"Certifikát {serial} byl úspěšně revokován a zapsán do CRL.",
        "revocation": revocation_meta,
        "webhook": webhook_res,
        "crl_url": "/crl.pem",
    }


# --- SPUŠTĚNÍ SERVERU ---

def start():
    """Funkce pro spuštění přes `uv run caserver` nebo `python main.py`."""
    uvicorn.run("main:app", host=settings.host, port=settings.port, reload=True)

if __name__ == "__main__":
    start()
