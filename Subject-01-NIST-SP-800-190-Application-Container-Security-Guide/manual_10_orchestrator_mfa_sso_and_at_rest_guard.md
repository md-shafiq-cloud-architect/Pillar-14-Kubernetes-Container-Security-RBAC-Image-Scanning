# Production Control & Kill-Switch Manual — `code_10_orchestrator_mfa_sso_and_at_rest_guard.py`

* **Title:** Cluster Admin MFA/SSO & Storage Encryption Guard
* **Linked Source Notes:** `Subject-01 -> Notes [3, 4]`
* **Script:** [`code_10_orchestrator_mfa_sso_and_at_rest_guard.py`](./code_10_orchestrator_mfa_sso_and_at_rest_guard.py)

## 1. Architect X-Ray
Mandates MFA and central SSO integration for cluster administrators and enforces NIST SP 800-111 encryption at rest for etcd and persistent volumes.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass mfa=True, sso=True, and encrypted=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with hardware FIDO2 WebAuthn MFA and customer-managed KMS keys (CMK).
* **3. Live Execution & Verification:** `python3 code_10_orchestrator_mfa_sso_and_at_rest_guard.py | kubectl get sc`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and trigger KMS key rotation on suspected compromise.
