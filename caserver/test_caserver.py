import os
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

        # 5. Vytvoření certifikátu pro Jana Nováka
        res = client.post("/api/certificates", json={
            "first_name": "Jan",
            "last_name": "Novák",
            "days": 365
        }, headers=headers)
        assert res.status_code == 200
        data = res.json()["certificate"]
        serial = data["serial"]
        assert data["common_name"] == "Jan Novák"
        assert data["email"] == "jan.novak@jdu-spat.cz"
        assert "BEGIN PRIVATE KEY" in data["pem"]
        assert "BEGIN CERTIFICATE" in data["pem"]
        print(f"✔ Vytvořen certifikát pro Jan Novák (serial: {serial}, email: {data['email']})")

        # 6. Stažení PEM balíčku
        res = client.get(f"/api/certificates/{serial}/download?format=pem", headers=headers)
        assert res.status_code == 200
        assert "BEGIN PRIVATE KEY" in res.text
        assert "BEGIN CERTIFICATE" in res.text
        print("✔ Stažení PEM balíčku (klíč + certifikát) OK")

        # 7. Stažení samostatného CRT
        res = client.get(f"/api/certificates/{serial}/download?format=cert", headers=headers)
        assert res.status_code == 200
        assert "BEGIN CERTIFICATE" in res.text
        assert "BEGIN PRIVATE KEY" not in res.text
        print("✔ Stažení samostatného CRT certifikátu OK")

        # 8. Ověření v seznamu platných certifikátů
        res = client.get("/api/certificates?status=valid", headers=headers)
        assert res.status_code == 200
        serials = [c["serial"] for c in res.json()]
        assert serial in serials
        print("✔ Seznam platných certifikátů obsahuje nový certifikát")

        # 9. Revokace certifikátu (včetně pokusu o webhook na VPN server)
        res = client.post(f"/api/certificates/{serial}/revoke", json={"reason": "unspecified"}, headers=headers)
        assert res.status_code == 200
        revoke_data = res.json()
        assert revoke_data["success"] is True
        assert revoke_data["revocation"]["status"] == "REVOKED"
        # Webhook byl volán a selhal korektně bez shození serveru (protože localhost:9999 neběží)
        assert revoke_data["webhook"]["success"] is False
        print("✔ Revokace certifikátu v OpenSSL a CRL provedena, webhook ošetřen")

        # 10. Kontrola CRL
        res = client.get("/crl.pem")
        assert res.status_code == 200
        assert "BEGIN X509 CRL" in res.text

        # 11. Ověření stavu v seznamu
        res = client.get("/api/certificates?status=revoked", headers=headers)
        assert res.status_code == 200
        revoked_serials = [c["serial"] for c in res.json()]
        assert serial in revoked_serials
        print("✔ Certifikát se nachází v seznamu revokovaných")

        # 12. Test Web UI (přihlášení session cookie)
        res = client.get("/", follow_redirects=False)
        assert res.status_code == 302  # přesměrování na /login
        
        login_res = client.post("/login", data={"password": "testpassword123"}, follow_redirects=False)
        assert login_res.status_code == 302
        cookies = login_res.cookies
        
        dash_res = client.get("/", cookies=cookies)
        assert dash_res.status_code == 200
        assert "jdu-spat.cz CA" in dash_res.text
        assert "Jan Novák" in dash_res.text
        print("✔ Webové rozhraní (login + dashboard HTML) OK")

        print("\n🎉 VŠECHNY TESTY ÚSPĚŠNĚ PROBĚHLY! 🎉")

if __name__ == "__main__":
    test_full_caserver_flow()
