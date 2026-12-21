![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# MASTER INDEX — Pillar-14-Kubernetes-Container-Security-RBAC-Image-Scanning

| Subject | Code File | Linked Notes | Primary Security Control |
| :--- | :--- | :--- | :--- |
| `Subject-01` | [`code_01_container_specific_host_os_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_01_container_specific_host_os_guard.py) | `[1, 2, 4]` | Container-Specific Immutable Host OS Guard |
| `Subject-01` | [`code_02_workload_sensitivity_isolation_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_02_workload_sensitivity_isolation_guard.py) | `[1, 3, 4]` | Kernel-Level Workload Sensitivity Isolation Guard |
| `Subject-01` | [`code_03_image_cvss_vulnerability_gate_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_03_image_cvss_vulnerability_gate_guard.py) | `[1, 3, 4, 5]` | CI/CD Container Image CVSS Quality Gate Guard |
| `Subject-01` | [`code_04_image_non_root_and_no_ssh_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_04_image_non_root_and_no_ssh_guard.py) | `[3, 4]` | Non-Root Container User & No-SSH Guard |
| `Subject-01` | [`code_05_image_cleartext_secrets_and_fips_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_05_image_cleartext_secrets_and_fips_guard.py) | `[3, 4]` | Cleartext Secrets & FIPS 140-3 Vault Guard |
| `Subject-01` | [`code_06_image_cosign_signature_and_sbom_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_06_image_cosign_signature_and_sbom_guard.py) | `[3, 4, 5]` | Sigstore Cosign Signature & SBOM Guard |
| `Subject-01` | [`code_07_registry_tls_and_rbac_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_07_registry_tls_and_rbac_guard.py) | `[3, 4]` | Container Registry TLS & RBAC Guard |
| `Subject-01` | [`code_08_registry_stale_image_and_tag_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_08_registry_stale_image_and_tag_guard.py) | `[3, 4]` | Registry Stale Image & ':latest' Tag Blocker |
| `Subject-01` | [`code_09_orchestrator_least_privilege_rbac_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_09_orchestrator_least_privilege_rbac_guard.py) | `[3, 4]` | Orchestrator Least-Privilege RBAC Guard |
| `Subject-01` | [`code_10_orchestrator_mfa_sso_and_at_rest_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_10_orchestrator_mfa_sso_and_at_rest_guard.py) | `[3, 4]` | Cluster Admin MFA/SSO & Storage Encryption Guard |
| `Subject-01` | [`code_11_overlay_network_segmentation_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_11_overlay_network_segmentation_guard.py) | `[2, 3, 4]` | Overlay Network Segmentation & Tier Isolation Guard |
| `Subject-01` | [`code_12_orchestrator_node_mtls_trust_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_12_orchestrator_node_mtls_trust_guard.py) | `[3, 4]` | Orchestrator Node mTLS & Enrollment Trust Guard |
| `Subject-01` | [`code_13_container_runtime_cve_and_escape_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_13_container_runtime_cve_and_escape_guard.py) | `[2, 3, 4, 5]` | OCI Container Runtime CVE & Escape Prevention Guard |
| `Subject-01` | [`code_14_container_egress_dynamic_firewall_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_14_container_egress_dynamic_firewall_guard.py) | `[3, 4, 5]` | Container-Aware Dynamic Egress Firewall Guard |
| `Subject-01` | [`code_15_privileged_mode_and_host_mount_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_15_privileged_mode_and_host_mount_guard.py) | `[3, 4]` | Privileged Container & Sensitive HostPath Blocker |
| `Subject-01` | [`code_16_seccomp_mac_and_cap_drop_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_16_seccomp_mac_and_cap_drop_guard.py) | `[2, 4, 5]` | seccomp Syscall, MAC & CAP_DROP ALL Guard |
| `Subject-01` | [`code_17_readonly_rootfs_and_malware_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_17_readonly_rootfs_and_malware_guard.py) | `[1, 3, 4]` | Read-Only RootFS & Runtime Behavioral Defense Guard |
| `Subject-01` | [`code_18_rogue_container_and_namespace_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_18_rogue_container_and_namespace_guard.py) | `[2, 3, 4]` | Rogue Container & Cgroups Resource Quota Guard |
| `Subject-01` | [`code_19_tpm_measured_boot_attestation_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_19_tpm_measured_boot_attestation_guard.py) | `[1, 5]` | Hardware TPM Measured Boot & Attestation Guard |
| `Subject-01` | [`code_20_container_lifecycle_forensics_guard.py`](./Subject-01-NIST-SP-800-190-Application-Container-Security-Guide/code_20_container_lifecycle_forensics_guard.py) | `[5, 6]` | Container SDLC Forensics & Key Revocation Guard |
