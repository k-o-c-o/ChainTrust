from evidence import verify_evidence


file_path = input("Enter evidence file path: ").strip()

result = verify_evidence(file_path)

print("\nEvidence Verification Result")
print("----------------------------")
print(f"Evidence Hash    : {result['evidence_hash']}")
print(f"Reference Hash   : {result['reference_hash']}")
print(f"Integrity Status : {result['integrity_status']}")