# CPS6007 – Decentralised Identity System

A proof-of-concept decentralised identity (DID) system built with FastAPI and RSA cryptography, 
addressing the Trust and Transparency challenge in the Arcis Financial scenario.

## Requirements
- Python 3.10+
- pip

## Installation

```bash
pip install fastapi uvicorn cryptography pytest httpx
```

## Running the API

```bash
cd backend
uvicorn main:app --reload
```

Then open: http://127.0.0.1:8000/docs (Swagger UI)

## Running the Tests

```bash
cd backend
pytest test_main.py -v
```

## Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | /create-identity | Create a new DID and RSA key pair |
| POST | /issue-credential | Sign a verifiable credential |
| POST | /verify-credential | Verify a credential's signature |
| GET  | /resolve-did/{username} | Return the public DID document |
| POST | /revoke-credential | Revoke a previously issued credential |

## Project Structure

```
CPS6007-DID-Project/
├── backend/
│   ├── main.py          # FastAPI application
│   └── test_main.py     # Pytest test suite
├── README.md            # This file
└── report/
    └── images/          # Screenshots used in report
```