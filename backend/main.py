from fastapi import FastAPI
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import uuid
import datetime

app = FastAPI(
    title="CPS6007 Decentralised Identity System",
    description="A proof-of-concept DID system for Arcis Financial using RSA cryptography and W3C Verifiable Credentials.",
    version="1.0.0"
)

# In-memory store (simulates a DID registry)
users = {}


# ── Home ──────────────────────────────────────────────────────────────────────

@app.get("/")
def home():
    return {"message": "Decentralised Identity System Running"}


# ── Create Identity ───────────────────────────────────────────────────────────

@app.post("/create-identity")
def create_identity(username: str):
    """
    Create a new decentralised identity (DID) for a user.
    Generates an RSA key pair and returns a W3C-compliant DID Document.
    """
    if username in users:
        return {"error": "User already exists"}

    # Generate RSA key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    # Serialize public key to PEM so it can be shared and verified independently
    public_key_pem = private_key.public_key().public_bytes(
        Encoding.PEM,
        PublicFormat.SubjectPublicKeyInfo
    ).decode()

    # Create a unique DID identifier in the Arcis namespace
    did = f"did:arcis:{username}-{uuid.uuid4().hex[:8]}"
    created = datetime.datetime.utcnow().isoformat() + "Z"

    # Store user data
    users[username] = {
        "private_key": private_key,
        "public_key": private_key.public_key(),
        "public_key_pem": public_key_pem,
        "did": did,
        "created": created,
        "credentials": {}
    }

    # Return a W3C DID Document
    did_document = {
        "@context": "https://www.w3.org/ns/did/v1",
        "id": did,
        "verificationMethod": [
            {
                "id": f"{did}#keys-1",
                "type": "RsaVerificationKey2018",
                "controller": did,
                "publicKeyPem": public_key_pem
            }
        ],
        "authentication": [f"{did}#keys-1"],
        "created": created
    }

    return {
        "message": f"Identity created for {username}",
        "did_document": did_document
    }


# ── Resolve DID ───────────────────────────────────────────────────────────────

@app.get("/resolve-did/{username}")
def resolve_did(username: str):
    """
    Resolve and return the public DID Document for a user.
    This is the decentralised lookup — anyone can retrieve a public key
    without needing a central authority.
    """
    if username not in users:
        return {"error": "DID not found"}

    user = users[username]
    return {
        "@context": "https://www.w3.org/ns/did/v1",
        "id": user["did"],
        "verificationMethod": [
            {
                "id": f"{user['did']}#keys-1",
                "type": "RsaVerificationKey2018",
                "controller": user["did"],
                "publicKeyPem": user["public_key_pem"]
            }
        ],
        "authentication": [f"{user['did']}#keys-1"],
        "created": user["created"]
    }


# ── Issue Credential ──────────────────────────────────────────────────────────

@app.post("/issue-credential")
def issue_credential(username: str, credential_type: str, claim: str):
    """
    Issue a W3C Verifiable Credential signed with the user's private key.
    The credential contains a structured claim and a cryptographic proof.
    """
    if username not in users:
        return {"error": "User not found"}

    user = users[username]

    # Build a W3C Verifiable Credential structure
    vc = {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiableCredential", credential_type],
        "issuer": user["did"],
        "issuanceDate": datetime.datetime.utcnow().isoformat() + "Z",
        "credentialSubject": {
            "id": user["did"],
            "claim": claim
        }
    }

    # Sign the credential using the user's private key
    vc_bytes = str(vc).encode()
    signature = user["private_key"].sign(
        vc_bytes,
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    # Store the credential so it can be revoked later
    credential_id = uuid.uuid4().hex
    users[username]["credentials"][credential_id] = {
        "vc": vc,
        "revoked": False
    }

    return {
        "credential_id": credential_id,
        "verifiable_credential": vc,
        "proof": {
            "type": "RsaSignature2018",
            "created": datetime.datetime.utcnow().isoformat() + "Z",
            "verificationMethod": f"{user['did']}#keys-1",
            "signatureValue": signature.hex()
        }
    }


# ── Verify Credential ─────────────────────────────────────────────────────────

@app.post("/verify-credential")
def verify_credential(username: str, credential_id: str, signature: str):
    """
    Verify a credential's cryptographic signature using the user's public key.
    Also checks whether the credential has been revoked.
    """
    if username not in users:
        return {"error": "User not found"}

    credentials = users[username].get("credentials", {})

    if credential_id not in credentials:
        return {"error": "Credential not found"}

    # Check revocation status before verifying
    if credentials[credential_id]["revoked"]:
        return {"valid": False, "reason": "Credential has been revoked"}

    vc = credentials[credential_id]["vc"]
    vc_bytes = str(vc).encode()

    try:
        users[username]["public_key"].verify(
            bytes.fromhex(signature),
            vc_bytes,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return {"valid": True, "credential": vc}
    except Exception:
        return {"valid": False, "reason": "Invalid signature"}


# ── Revoke Credential ─────────────────────────────────────────────────────────

@app.post("/revoke-credential")
def revoke_credential(username: str, credential_id: str):
    """
    Revoke a previously issued credential.
    Once revoked, verification will fail even with a valid signature.
    """
    if username not in users:
        return {"error": "User not found"}

    credentials = users[username].get("credentials", {})

    if credential_id not in credentials:
        return {"error": "Credential not found"}

    if credentials[credential_id]["revoked"]:
        return {"message": "Credential was already revoked"}

    users[username]["credentials"][credential_id]["revoked"] = True

    return {"message": f"Credential {credential_id} has been successfully revoked"}