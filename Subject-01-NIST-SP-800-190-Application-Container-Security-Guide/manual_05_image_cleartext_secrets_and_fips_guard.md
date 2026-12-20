# Production Control & Kill-Switch Manual — `code_05_image_cleartext_secrets_and_fips_guard.py`

* **Title:** Cleartext Secrets & FIPS 140-3 Vault Guard
* **Linked Source Notes:** `Subject-01 -> Notes [3, 4]`
* **Script:** [`code_05_image_cleartext_secrets_and_fips_guard.py`](./code_05_image_cleartext_secrets_and_fips_guard.py)

## 1. Architect X-Ray
Blocks hardcoded credentials in image layers and mandates FIPS 140-3 validated secret managers delivering secrets via in-memory runtime mounts.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass embedded=False, fips_ok=True, and runtime_mount=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with short-lived dynamic secrets and KMS envelope encryption; never bake .env files.
* **3. Live Execution & Verification:** `python3 code_05_image_cleartext_secrets_and_fips_guard.py | kubectl get secrets`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and rotate exposed credentials immediately.
