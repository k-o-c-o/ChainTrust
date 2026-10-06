from evidence import verify_evidence


file_path = input("Enter evidence file path: ").strip()
reference_hash = input("Enter reference SHA-256 hash (press Enter if unavailable): ").strip()

if reference_hash == "":
    reference_hash = None

result = verify_evidence(file_path, reference_hash)

print("\nEvidence Verification Result")
print("----------------------------")
print(f"Evidence Hash    : {result['evidence_hash']}")
print(f"Reference Hash   : {result['reference_hash']}")
print(f"Integrity Status : {result['integrity_status']}")