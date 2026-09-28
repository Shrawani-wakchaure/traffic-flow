"""
TrafficCore Blockchain Security Module
Provides a cryptographic, tamper-proof audit ledger for IoT traffic alerts and security incidents.
"""

import hashlib
import json
import time
import os

def create_hash(data: str) -> str:
    """Helper function to create a SHA-256 hash of a string."""
    return hashlib.sha256(data.encode('utf-8')).hexdigest()


class Block:
    def __init__(self, index: int, transactions: list, timestamp: float = None, previous_hash: str = "", nonce: int = 0, block_hash: str = None):
        self.index = index
        self.transactions = transactions
        self.timestamp = timestamp or time.time()
        self.previous_hash = previous_hash
        self.nonce = nonce
        self.hash = block_hash or self.compute_hash()

    def compute_hash(self) -> str:
        """Calculates the SHA-256 cryptographic hash of the block contents."""
        block_string = json.dumps({
            "index": self.index,
            "transactions": self.transactions,
            "timestamp": self.timestamp,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce
        }, sort_keys=True)
        return hashlib.sha256(block_string.encode('utf-8')).hexdigest()

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "timestamp_str": time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(self.timestamp)),
            "transactions": self.transactions,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce,
            "hash": self.hash
        }


class Blockchain:
    def __init__(self, storage_path: str = "data/blockchain.json", difficulty: int = 2):
        self.storage_path = storage_path
        self.difficulty = difficulty
        self.unconfirmed_transactions = []
        self.chain = []

        # Load existing chain if available, otherwise create genesis block
        if not self.load_from_file():
            self.create_genesis_block()

    def create_genesis_block(self):
        """Creates the initial genesis block for the traffic ledger."""
        genesis_block = Block(
            index=0,
            transactions=[{
                "type": "GENESIS",
                "message": "TrafficCore Decentralized Security Ledger Initialized",
                "timestamp": time.time(),
                "node": "CENTRAL-CONTROLLER-01"
            }],
            previous_hash="0" * 64,
            nonce=0
        )
        genesis_block.hash = genesis_block.compute_hash()
        self.chain = [genesis_block]
        self.save_to_file()

    @property
    def last_block(self) -> Block:
        return self.chain[-1]

    def add_transaction(self, transaction: dict) -> int:
        """Adds a traffic threat log or telemetry alert to pending transactions."""
        if not isinstance(transaction, dict):
            transaction = {"data": str(transaction)}
        
        # Ensure timestamp and transaction hash exist
        if "timestamp" not in transaction:
            transaction["timestamp"] = time.time()
            transaction["timestamp_str"] = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(transaction["timestamp"]))
        
        tx_signature = hashlib.sha256(json.dumps(transaction, sort_keys=True).encode('utf-8')).hexdigest()
        transaction["tx_hash"] = tx_signature

        self.unconfirmed_transactions.append(transaction)
        return self.last_block.index + 1

    def proof_of_work(self, block: Block) -> str:
        """Finds a valid proof of work matching the current difficulty."""
        block.nonce = 0
        computed_hash = block.compute_hash()
        target = "0" * self.difficulty
        while not computed_hash.startswith(target):
            block.nonce += 1
            computed_hash = block.compute_hash()
        return computed_hash

    def add_block(self, block: Block, proof: str) -> bool:
        """Validates and appends a newly mined block to the chain."""
        previous_hash = self.last_block.hash
        if previous_hash != block.previous_hash:
            return False

        if not self.is_valid_proof(block, proof):
            return False

        block.hash = proof
        self.chain.append(block)
        self.save_to_file()
        return True

    def is_valid_proof(self, block: Block, block_hash: str) -> bool:
        return (block_hash.startswith("0" * self.difficulty) and
                block_hash == block.compute_hash())

    def mine(self) -> Block | None:
        """Mines pending transactions into a new verified block."""
        if not self.unconfirmed_transactions:
            return None

        last_block = self.last_block
        new_block = Block(
            index=last_block.index + 1,
            transactions=list(self.unconfirmed_transactions),
            timestamp=time.time(),
            previous_hash=last_block.hash
        )

        proof = self.proof_of_work(new_block)
        added = self.add_block(new_block, proof)
        if added:
            self.unconfirmed_transactions = []
            return new_block
        return None

    def is_chain_valid(self) -> tuple[bool, str]:
        """Validates cryptographic integrity of the entire blockchain."""
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            prev = self.chain[i - 1]

            # Verify computed hash matches recorded hash
            if current.hash != current.compute_hash():
                return False, f"Block #{current.index} data has been tampered with! Hash mismatch."

            # Verify previous hash link
            if current.previous_hash != prev.hash:
                return False, f"Block #{current.index} previous_hash link is broken (does not match Block #{prev.index} hash)."

            # Verify proof of work
            if not current.hash.startswith("0" * self.difficulty):
                return False, f"Block #{current.index} does not satisfy proof-of-work difficulty."

        return True, "Blockchain integrity 100% verified. All blocks cryptographically valid."

    def to_dict(self) -> dict:
        is_valid, status_msg = self.is_chain_valid()
        return {
            "length": len(self.chain),
            "chain": [block.to_dict() for block in self.chain],
            "unconfirmed_transactions": self.unconfirmed_transactions,
            "is_valid": is_valid,
            "status_message": status_msg,
            "difficulty": self.difficulty
        }

    def save_to_file(self):
        """Persists the blockchain to storage."""
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        data = {
            "difficulty": self.difficulty,
            "chain": [block.to_dict() for block in self.chain],
            "unconfirmed_transactions": self.unconfirmed_transactions
        }
        with open(self.storage_path, "w") as f:
            json.dump(data, f, indent=4)

    def load_from_file(self) -> bool:
        """Loads chain from file if it exists."""
        if not os.path.exists(self.storage_path):
            return False
        try:
            with open(self.storage_path, "r") as f:
                data = json.load(f)
            self.difficulty = data.get("difficulty", self.difficulty)
            self.unconfirmed_transactions = data.get("unconfirmed_transactions", [])
            self.chain = []
            for b in data.get("chain", []):
                block = Block(
                    index=b["index"],
                    transactions=b["transactions"],
                    timestamp=b["timestamp"],
                    previous_hash=b["previous_hash"],
                    nonce=b["nonce"],
                    block_hash=b["hash"]
                )
                self.chain.append(block)
            return len(self.chain) > 0
        except Exception as e:
            print(f"Failed to load blockchain: {e}")
            return False

    def tamper_block_for_demo(self, block_index: int, fake_threat: str = "TAMPERED: Unauthorized Alteration") -> bool:
        """Demonstrates blockchain immutability by artificially corrupting a block transaction."""
        if 0 < block_index < len(self.chain):
            self.chain[block_index].transactions = [{"threat": fake_threat, "tampered": True}]
            # Intentionally do not update block hash so validation fails
            self.save_to_file()
            return True
        return False


# Global singleton instance for easy import
blockchain = Blockchain()

if __name__ == "__main__":
    log = "Malware detected on Camera C"
    hash_value = create_hash(log)
    print("Hash value:", hash_value)

    print("\n--- Initializing Blockchain Test ---")
    bc = Blockchain(storage_path="data/test_blockchain.json")
    print("Genesis Block:", bc.chain[0].hash)

    bc.add_transaction({"device": "Signal A", "threat": "Spoofing", "risk": 85})
    bc.add_transaction({"device": "Camera C", "threat": "Malware", "risk": 95})
    mined = bc.mine()
    print(f"Mined Block #{mined.index} with hash: {mined.hash}")

    valid, msg = bc.is_chain_valid()
    print("Chain validity:", valid, "|", msg)