import json
from .security_manager import SecurityManager

class CoreReceiver:
    def __init__(self):
        self.sec = SecurityManager(role="receiver")

    def receive_packet(self, token, payload_str, signature):
        print("\n[RECEIVER] Processing incoming packet...")

        # DAY 2: JWT Hardening
        is_valid_token, reason = self.sec.validate_token(token)
        if not is_valid_token:
            print(f"[SECURITY REJECTION] Token Invalid: {reason}")
            self.sec.log_event("logs/security_rejections.json", {"reason": reason, "type": "JWT_FAIL"})
            return

        # DAY 1: Signature Verification
        if not self.sec.verify_signature(payload_str, signature):
            print("[SECURITY REJECTION] Signature Mismatch!")
            self.sec.log_event("logs/security_rejections.json", {"payload": payload_str, "type": "SIGNATURE_FAIL"})
            return

        data = json.loads(payload_str)
        
        # DAY 3: Anti-Replay
        if self.sec.check_replay(data['nonce']):
            print(f"[SECURITY REJECTION] Replay Detected! Nonce: {data['nonce']}")
            return

        # DAY 4: Hash Chain Update
        self.sec.update_chain(payload_str)
        
        print(f"[SUCCESS] Packet Accepted & Chained: {data['msg']}")