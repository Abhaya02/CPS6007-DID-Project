from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


# ── Home ──────────────────────────────────────────────────────────────────────

def test_home():
    response = client.get("/")
    assert response.status_code == 200
    assert "message" in response.json()


# ── Create Identity ───────────────────────────────────────────────────────────

def test_create_identity():
    response = client.post("/create-identity?username=testuser1")
    assert response.status_code == 200
    data = response.json()
    assert "did_document" in data
    assert data["did_document"]["@context"] == "https://www.w3.org/ns/did/v1"
    assert "verificationMethod" in data["did_document"]
    assert data["did_document"]["id"].startswith("did:arcis:")

def test_duplicate_identity():
    client.post("/create-identity?username=dupuser")
    response = client.post("/create-identity?username=dupuser")
    assert response.json()["error"] == "User already exists"


# ── Resolve DID ───────────────────────────────────────────────────────────────

def test_resolve_did():
    client.post("/create-identity?username=resolveuser")
    response = client.get("/resolve-did/resolveuser")
    assert response.status_code == 200
    data = response.json()
    assert "verificationMethod" in data
    assert data["id"].startswith("did:arcis:")

def test_resolve_did_not_found():
    response = client.get("/resolve-did/doesnotexist")
    assert response.json()["error"] == "DID not found"


# ── Issue Credential ──────────────────────────────────────────────────────────

def test_issue_credential():
    client.post("/create-identity?username=issueuser")
    response = client.post(
        "/issue-credential?username=issueuser&credential_type=ArcisKYC&claim=verified_customer"
    )
    assert response.status_code == 200
    data = response.json()
    assert "credential_id" in data
    assert "proof" in data
    assert "verifiable_credential" in data
    assert data["verifiable_credential"]["issuer"].startswith("did:arcis:")

def test_issue_credential_user_not_found():
    response = client.post(
        "/issue-credential?username=nobody&credential_type=ArcisKYC&claim=test"
    )
    assert response.json()["error"] == "User not found"


# ── Verify Credential ─────────────────────────────────────────────────────────

def test_verify_valid_credential():
    client.post("/create-identity?username=verifyuser")
    issue_resp = client.post(
        "/issue-credential?username=verifyuser&credential_type=ArcisKYC&claim=verified_customer"
    )
    data = issue_resp.json()
    credential_id = data["credential_id"]
    signature = data["proof"]["signatureValue"]

    verify_resp = client.post(
        f"/verify-credential?username=verifyuser&credential_id={credential_id}&signature={signature}"
    )
    assert verify_resp.json()["valid"] == True

def test_verify_invalid_signature():
    client.post("/create-identity?username=badsiguser")
    issue_resp = client.post(
        "/issue-credential?username=badsiguser&credential_type=ArcisKYC&claim=test"
    )
    credential_id = issue_resp.json()["credential_id"]

    verify_resp = client.post(
        f"/verify-credential?username=badsiguser&credential_id={credential_id}&signature=abcd1234"
    )
    assert verify_resp.json()["valid"] == False

def test_verify_credential_not_found():
    client.post("/create-identity?username=nocreduser")
    response = client.post(
        "/verify-credential?username=nocreduser&credential_id=fakeid&signature=abcd"
    )
    assert response.json()["error"] == "Credential not found"


# ── Revoke Credential ─────────────────────────────────────────────────────────

def test_revoke_credential():
    client.post("/create-identity?username=revokeuser")
    issue_resp = client.post(
        "/issue-credential?username=revokeuser&credential_type=ArcisKYC&claim=verified"
    )
    credential_id = issue_resp.json()["credential_id"]
    signature = issue_resp.json()["proof"]["signatureValue"]

    # Revoke it
    revoke_resp = client.post(
        f"/revoke-credential?username=revokeuser&credential_id={credential_id}"
    )
    assert "revoked" in revoke_resp.json()["message"]

    # Verify should now fail with revocation reason
    verify_resp = client.post(
        f"/verify-credential?username=revokeuser&credential_id={credential_id}&signature={signature}"
    )
    assert verify_resp.json()["valid"] == False
    assert verify_resp.json()["reason"] == "Credential has been revoked"

def test_revoke_already_revoked():
    client.post("/create-identity?username=alreadyrevoked")
    issue_resp = client.post(
        "/issue-credential?username=alreadyrevoked&credential_type=ArcisKYC&claim=test"
    )
    credential_id = issue_resp.json()["credential_id"]

    client.post(f"/revoke-credential?username=alreadyrevoked&credential_id={credential_id}")
    response = client.post(f"/revoke-credential?username=alreadyrevoked&credential_id={credential_id}")
    assert "already revoked" in response.json()["message"]
    