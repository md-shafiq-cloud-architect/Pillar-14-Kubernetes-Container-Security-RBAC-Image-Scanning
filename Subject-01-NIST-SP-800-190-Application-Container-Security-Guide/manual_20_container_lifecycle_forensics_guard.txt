# Production Control & Kill-Switch Manual — `code_20_container_lifecycle_forensics_guard.py`

* **Title:** Container SDLC Forensics & Key Revocation Guard
* **Linked Source Notes:** `Subject-01 -> Notes [5, 6]`
* **Script:** [`code_20_container_lifecycle_forensics_guard.py`](./code_20_container_lifecycle_forensics_guard.py)

## 1. Architect X-Ray
Ensures ephemeral container logs stream to an external SIEM, captures forensic snapshots before termination, and revokes keys per NIST SP 800-61 Rev. 3.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass siem_ok=True, snapshot_ok=True, and revoked_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with immutable WORM log buckets and automated incident-response playbooks.
* **3. Live Execution & Verification:** `python3 code_20_container_lifecycle_forensics_guard.py | kubectl logs <pod> --previous`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c), snapshot container filesystem, and revoke service tokens.
