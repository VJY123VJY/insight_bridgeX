import json
import jwt
import time
import hashlib
import os
from collections import deque
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

class SecurityManager:
    def __init__(self, role="receiver"):
        self.role = role
        self.replay_cache = deque(maxlen=1000) # DAY 3: Rolling cache
        self.chain = []
        self.load_keys()
        self.load_chain()

    def load_keys(self):
        # DAY 1: Load Keys
        try:
            with open("keys/private_key.pem", "rb") as f:
                self.private_key = serialization.load_pem_private_key(f.read(), password=None)
            with open("keys/public_key.pem", "rb") as f:
                self.public_key = serialization.load_pem_public_key(f.read())
        except FileNotFoundError:
            print("[CRITICAL] Keys not found. Run generate_keys.py first.")

    # --- DAY 1: Signature Verification ---
    def verify_signature(self, payload, signature):
        try:
            self.public_key.verify(
                signature,
                payload.encode('utf-8'),
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
            return True
        except InvalidSignature:
            return False

    def sign_data(self, payload):
        return self.private_key.sign(
            payload.encode('utf-8'),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )

    # --- DAY 2: JWT Logic ---
    def generate_token(self):
        payload = {
            "iss": "insight_core",
            "aud": "insight_bridge",
            "role": "bridge", # Role enforcement
            "exp": time.time() + 3600
        }
        return jwt.encode(payload, self.private_key, algorithm="RS256")

    def validate_token(self, token):
        try:
            decoded = jwt.decode(token, self.public_key, algorithms=["RS256"], audience="insight_bridge", issuer="insight_core")
            if decoded.get("role") != "bridge":
                return False, "Invalid Role"
            return True, "Valid"
        except jwt.ExpiredSignatureError:
            return False, "Token Expired"
        except jwt.InvalidTokenError:
            return False, "Invalid Token"

    # --- DAY 3: Anti-Replay ---
    def check_replay(self, nonce):
        if nonce in self.replay_cache:
            self.log_event("logs/replay_attempts.json", {"nonce": nonce, "timestamp": time.time(), "action": "REJECT"})
            return True # Is Replay
        self.replay_cache.append(nonce)
        return False

    # --- DAY 4: Hash Chain ---
    def update_chain(self, payload):
        payload_hash = hashlib.sha256(payload.encode()).hexdigest()
        
        # Link to previous
        if not self.chain:
            prev_hash = "GENESIS_0000000000" 
        else:
            prev_hash = self.chain[-1]['curr_hash']
            
        # Chain[n] = SHA256(Chain[n-1] + Payload)
        new_block_hash = hashlib.sha256((prev_hash + payload_hash).encode()).hexdigest()
        
        entry = {
            "index": len(self.chain),
            "prev_hash": prev_hash,
            "data_hash": payload_hash,
            "curr_hash": new_block_hash,
            "timestamp": time.time()
        }
        self.chain.append(entry)
        
        # Persist to disk
        with open("logs/audit_chain.json", "w") as f:
            json.dump(self.chain, f, indent=2)

    def load_chain(self):
        if os.path.exists("logs/audit_chain.json"):
            try:
                with open("logs/audit_chain.json", "r") as f:
                    self.chain = json.load(f)
            except:
                self.chain = []

    # --- Helper: Logging ---
    def log_event(self, filename, data):
        if not os.path.exists("logs"): os.makedirs("logs")
        
        existing = []
        if os.path.exists(filename):
            with open(filename, "r") as f:
                try: existing = json.load(f)
                except: pass
        
        existing.append(data)
        with open(filename, "w") as f:
            json.dump(existing, f, indent=2)