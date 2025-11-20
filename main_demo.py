from src.sender import BridgeSender
from src.receiver import CoreReceiver
import time
import json
import uuid

def run_demo():
    print("=== InsightBridge Phase III Security Demo ===\n")
    
    receiver = CoreReceiver()
    sender = BridgeSender()

    # 1. Normal Operation
    print("--- TEST 1: Valid Transaction ---")
    sender.add_to_buffer("Financial Report Q3")
    sender.process_buffer_and_send(receiver.receive_packet)

    # 2. Replay Attack Simulation (Day 3)
    print("\n--- TEST 2: Replay Attack ---")
    # We manually reconstruct a valid packet we just sent
    last_nonce = list(receiver.sec.replay_cache)[-1]
    payload = json.dumps({"msg": "Financial Report Q3", "nonce": last_nonce})
    sig = sender.sec.sign_data(payload)
    # Attacker tries to resend
    receiver.receive_packet(sender.token, payload, sig)

    # 3. Buffer Corruption (Day 5)
    print("\n--- TEST 3: Buffer Integrity ---")
    sender.add_to_buffer("Critical User Data")
    # Maliciously modify buffer directly
    sender.buffer[0]['data'] = "INJECTED MALWARE"
    sender.process_buffer_and_send(receiver.receive_packet)

    # 4. Invalid Signature (Day 1)
    print("\n--- TEST 4: Signature Spoofing ---")
    fake_payload = json.dumps({"msg": "Unauthorized Transfer", "nonce": str(uuid.uuid4())})
    fake_sig = b'invalid_signature_bytes'
    receiver.receive_packet(sender.token, fake_payload, fake_sig)

    # 5. Stop Heartbeat
    sender.stop()
    print("\n=== Demo Complete. Check /logs folder for audit trails. ===")

if __name__ == "__main__":
    run_demo()