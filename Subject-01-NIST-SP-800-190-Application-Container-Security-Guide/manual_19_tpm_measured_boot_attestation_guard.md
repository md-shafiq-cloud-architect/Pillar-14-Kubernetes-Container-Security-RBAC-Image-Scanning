# Production Control & Kill-Switch Manual — `code_19_tpm_measured_boot_attestation_guard.py`

* **Title:** Hardware TPM Measured Boot & Attestation Guard
* **Linked Source Notes:** `Subject-01 -> Notes [1, 5]`
* **Script:** [`code_19_tpm_measured_boot_attestation_guard.py`](./code_19_tpm_measured_boot_attestation_guard.py)

## 1. Architect X-Ray
Enforces hardware TPM 2.0 Root of Trust for Measurement (RTM) per NIST SP 800-147/155/193, UEFI Secure Boot, and PCR quote verification.

## 2. Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass tpm_ok=True, secure_boot=True, and quote_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with remote attestation gates blocking unattested nodes from receiving secrets.
* **3. Live Execution & Verification:** `python3 code_19_tpm_measured_boot_attestation_guard.py | tpm2_pcrread sha256:0,7`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and quarantine nodes failing PCR attestation.
