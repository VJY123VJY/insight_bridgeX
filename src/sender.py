import uuid
import time
import threading
import hashlib
import json
from .security_manager import SecurityManager

class BridgeSender:
    def __init__(self):
        self.sec = SecurityManager(role="sender")
        self.token = self.sec.generate_token() # Bridge generates/holds token
        self.buffer = [] 
        self.running = True
        
        # DAY 6: Heartbeat Thread
        self.hb_thread = threading.Thread(target=self.heartbeat_loop)
        self.hb_thread.daemon = True
        self.hb_thread.start()

    def add_to_buffer(self, data):
        # Create integrity fingerprint
        fingerprint = hashlib.sha256(data.encode()).hexdigest()
        entry = {"data": data, "fingerprint": fingerprint, "status": "pending"}
        self.buffer.append(entry)

    def process_buffer_and_send(self, receiver_callback):
        # DAY 5: Buffer Integrity Validation
        for item in list(self.buffer):
            # Recompute hash
            current_hash = hashlib.sha256(item['data'].encode()).hexdigest()
            
            if current_hash != item['fingerprint']:
                print(f"[SENDER ALERT] Buffer Corruption Detected! Quarantining item.")
                self.sec.log_event("logs/buffer_quarantine.json", item)
                self.buffer.remove(item)
                continue

            # Prepare Packet (Day 3 Nonce)
            nonce = str(uuid.uuid4())
            payload = json.dumps({"msg": item['data'], "nonce": nonce})
            
            # Sign Packet
            signature = self.sec.sign_data(payload)
            
            # Transmit
            print(f"[SENDER] Sending: {item['data'][:15]}...")
            receiver_callback(self.token, payload, signature)
            self.buffer.remove(item)

    def heartbeat_loop(self):
        while self.running:
            time.sleep(5) # Shortened from 30s for Demo purposes
            # DAY 6: Heartbeat Payload
            hb_data = {
                "type": "heartbeat",
                "status": "healthy",
                "load": len(self.buffer),
                "timestamp": time.time()
            }
            print(f"[HEARTBEAT] {json.dumps(hb_data)}")

    def stop(self):
        self.running = False