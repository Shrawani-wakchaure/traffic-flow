import hashlib

def create_hash(data):

    return hashlib.sha256(data.encode()).hexdigest()

log = "Malware detected on Camera C"

hash_value = create_hash(log)

print(hash_value)