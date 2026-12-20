# Production Control & Kill-Switch Manual — `code_06_image_cosign_signature_and_sbom_guard.py`

* **Title:** Sigstore Cosign Signature & SBOM Guard
* **Linked Source Notes:** `Subject-01 -> Notes [3, 4, 5]`
* **Script:** [`code_06_image_cosign_signature_and_sbom_guard.py`](./code_06_image_cosign_signature_and_sbom_guard.py)

## 1. Architect X-Ray
Prevents poisoned images by requiring cryptographic Cosign/Notary v2 signatures, attached SBOM attestations, and immutable @sha256: digest pinning.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass signed=True, sbom=True, and image_ref='registry.corp/app@sha256:...' into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten admission controllers to reject all unsigned or tag-only image references.
* **3. Live Execution & Verification:** `python3 code_06_image_cosign_signature_and_sbom_guard.py | cosign verify <image@sha256:...>`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and block untrusted registry keys in admission policy.
