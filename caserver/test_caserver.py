import os
import subprocess
import tempfile
from pathlib import Path
from fastapi.testclient import TestClient

def test_full_caserver_flow():
    with tempfile.TemporaryDirectory() as td:
        os.environ["CA_DIR"] = td
        os.environ["ADMIN_PASSWORD"] = "testpassword123"
        os.environ["VPN_REVOKE_URL"] = "http://localhost:9999/mock-revoke"
        
        # Import po nastavení ENV proměnných
        from config import settings
        settings.ca_dir = Path(td)
        settings.admin_password = "testpassword123"
        settings.vpn_revoke_url = "http://localhost:9999/mock-revoke"
        
        import ca_manager
        ca_manager.settings = settings
        import main
        main.settings = settings
        main.ca_mgr = ca_manager.CAManager(ca_dir=Path(td))

        client = TestClient(main.app)

        # 1. Health check (veřejný)
        res = client.get("/api/health")
        assert res.status_code == 200
        assert res.json()["status"] == "healthy"
        print("✔ Health check OK")

        # 2. Veřejné CRL a CA
        res = client.get("/ca.crt")
        assert res.status_code == 200
        assert "BEGIN CERTIFICATE" in res.text
        print("✔ /ca.crt OK")

        res = client.get("/crl.pem")
        assert res.status_code == 200
        assert "BEGIN X509 CRL" in res.text
        print("✔ /crl.pem OK")

        # 3. Neautorizovaný přístup k API
        res = client.get("/api/certificates")
        assert res.status_code == 401
        print("✔ Auth check OK (nepřihlášený zamítnut)")

        # 4. Přihlášení přes API
        res = client.post("/api/auth/login", json={"password": "wrongpassword"})
        assert res.status_code == 401

        res = client.post("/api/auth/login", json={"password": "testpassword123"})
        assert res.status_code == 200
        token = res.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}
        print("✔ API Login OK")

        # 5. Vytvoření certifikátu pro Jiřího Nováka (test odstranění diakritiky v CN)
        res = client.post("/api/certificates", json={
            "first_name": "Jiří",
            "last_name": "Novák",
            "days": 365
        }, headers=headers)
        assert res.status_code == 200
        data = res.json()["certificate"]
        serial = data["serial"]
        
        # Ověření, že CN je bez háčků a čárek!
        assert data["common_name"] == "Jiri Novak", f"Očekáváno 'Jiri Novak', ale bylo '{data['common_name']}'"
        assert data["email"] == "jiri.novak@jdu-spat.cz"
        assert "BEGIN PRIVATE KEY" in data["pem"]
        assert "BEGIN CERTIFICATE" in data["pem"]
        print(f"✔ Vytvořen certifikát s CN bez diakritiky: '{data['common_name']}' (serial: {serial}, email: {data['email']})")

        # 6. Stažení PEM balíčku
        res = client.get(f"/api/certificates/{serial}/download?format=pem", headers=headers)
        assert res.status_code == 200
        assert "BEGIN PRIVATE KEY" in res.text
        assert "BEGIN CERTIFICATE" in res.text
        print("✔ Stažení PEM balíčku (klíč + certifikát) OK")

        # 7. Stažení PKCS#12 (.p12) pro Firefox
        res_p12 = client.get(f"/api/certificates/{serial}/download?format=p12", headers=headers)
        assert res_p12.status_code == 200
        assert res_p12.headers["content-type"] == "application/x-pkcs12"
        p12_bytes = res_p12.content
        assert len(p12_bytes) > 500
        
        # Ověření obsahu PKCS#12 přes OpenSSL pkcs12 -info
        p12_temp_file = Path(td) / "test_verify.p12"
        p12_temp_file.write_bytes(p12_bytes)
        info_out = subprocess.check_output([
            "openssl", "pkcs12", "-info", "-in", str(p12_temp_file),
            "-passin", "pass:", "-nodes"
        ], stderr=subprocess.DEVNULL).decode()
        assert "CN=Jiri Novak" in info_out
        assert "CN=jdu-spat CA" in info_out
        assert "BEGIN PRIVATE KEY" in info_out
        print("✔ Stažení a validace PKCS#12 (.p12) pro Firefox proběhlo úspěšně")

        # 8. Stažení samostatného CRT
        res = client.get(f"/api/certificates/{serial}/download?format=cert", headers=headers)
        assert res.status_code == 200
        assert "BEGIN CERTIFICATE" in res.text
        assert "BEGIN PRIVATE KEY" not in res.text
        print("✔ Stažení samostatného CRT certifikátu OK")

        # 9. Ověření v seznamu platných certifikátů
        res = client.get("/api/certificates?status=valid", headers=headers)
        assert res.status_code == 200
        serials = [c["serial"] for c in res.json()]
        assert serial in serials
        print("✔ Seznam platných certifikátů obsahuje nový certifikát")

        # 10. Revokace certifikátu (včetně pokusu o webhook na VPN server)
        res = client.post(f"/api/certificates/{serial}/revoke", json={"reason": "unspecified"}, headers=headers)
        assert res.status_code == 200
        revoke_data = res.json()
        assert revoke_data["success"] is True
        assert revoke_data["revocation"]["status"] == "REVOKED"
        assert revoke_data["webhook"]["success"] is False
        print("✔ Revokace certifikátu v OpenSSL a CRL provedena, webhook ošetřen")

        # 11. Kontrola CRL
        res = client.get("/crl.pem")
        assert res.status_code == 200
        assert "BEGIN X509 CRL" in res.text

        # 12. Ověření stavu v seznamu
        res = client.get("/api/certificates?status=revoked", headers=headers)
        assert res.status_code == 200
        revoked_serials = [c["serial"] for c in res.json()]
        assert serial in revoked_serials
        print("✔ Certifikát se nachází v seznamu revokovaných")

        # 13. Test Web UI (přihlášení session cookie a zobrazení v dashboardu)
        res = client.get("/", follow_redirects=False)
        assert res.status_code == 302  # přesměrování na /login
        
        login_res = client.post("/login", data={"password": "testpassword123"}, follow_redirects=False)
        assert login_res.status_code == 302
        cookies = login_res.cookies
        
        dash_res = client.get("/", cookies=cookies)
        assert dash_res.status_code == 200
        assert "jdu-spat.cz CA" in dash_res.text
        assert "Jiri Novak" in dash_res.text
        assert "P12 (Firefox)" in dash_res.text
        print("✔ Webové rozhraní (dashboard s P12 tlačítkem) OK")

        print("\n🎉 VŠECHNY TESTY ÚSPĚŠNĚ PROBĚHLY! 🎉")

if __name__ == "__main__":
    test_full_caserver_flow()
