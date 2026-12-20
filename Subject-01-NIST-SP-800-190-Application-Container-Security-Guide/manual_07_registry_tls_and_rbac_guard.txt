# Production Control & Kill-Switch Manual — `code_07_registry_tls_and_rbac_guard.py`

* **Title:** Container Registry TLS & RBAC Guard
* **Linked Source Notes:** `Subject-01 -> Notes [3, 4]`
* **Script:** [`code_07_registry_tls_and_rbac_guard.py`](./code_07_registry_tls_and_rbac_guard.py)

## 1. Architect X-Ray
Enforces encrypted TLS transport to registries, disables anonymous pull/push access, and requires registry audit logging to prevent MITM tampering.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tls_ok=True, anon_pull=False, and audit_on=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with mutual TLS client certificates and CI-service-only push RBAC.
* **3. Live Execution & Verification:** `python3 code_07_registry_tls_and_rbac_guard.py | curl -I https://<registry>/v2/`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and revoke compromised registry push tokens.
