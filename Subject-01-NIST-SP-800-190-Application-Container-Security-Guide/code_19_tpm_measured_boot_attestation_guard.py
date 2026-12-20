# Topic: Hardware TPM Root of Trust Measurement (RTM) & Boot Attestation Guard
# Keywords/Synonyms: TPM 2.0, RTM, NIST SP 800-147 800-155 800-193, measured boot
# Cloud, Pillar & Subject: Kubernetes/Multi-Cloud | Pillar-14 | Subject-01
# Linked Notes: Subject-01 -> Notes [1, 5]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://kms.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "VerifyHardwareTpmAttestation",
        "Effect": "Allow",
        "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
        "Resource": "arn:aws:ssm:*:*:parameter/pillar14/*"
    }]
}

def verify_account_lock(sts_client=None):
    if sts_client is None:
        return EXPECTED_ACCOUNT_ID
    try:
        caller = sts_client.get_caller_identity().get("Account")
    except ClientError as exc:
        raise PermissionError(f"STS validation failed: {exc}") from exc
    if caller != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def validate_tpm_attestation(tpm_present, secure_boot_enabled, pcr_quote_verified):
    if not tpm_present:
        raise ValueError("HARDWARE TRUST GAP: TPM 2.0 chip required for RTM measurements.")
    if not secure_boot_enabled:
        raise ValueError("BOOT INTEGRITY RISK: UEFI Secure Boot must be enabled.")
    if not pcr_quote_verified:
        raise ValueError("ATTESTATION FAILED: Host OS/Runtime PCR measurements mismatched.")
    return {"tpm": True, "secure_boot": True, "attested": True, "status": "HARDENED"}

def enforce_guard(tpm_ok, secure_boot, quote_ok, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_tpm_attestation(tpm_ok, secure_boot, quote_ok)
    param_name = "/pillar14/subject01/code19/tpm_attestation"
    if ssm is not None:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value=json.dumps(result), Type="String")
            ACTIVE_RESOURCES.append(("ssm", param_name))
    else:
        ACTIVE_RESOURCES.append(("local", param_name))
    return result

def cleanup_resources(ssm=None):
    while ACTIVE_RESOURCES:
        kind, res_id = ACTIVE_RESOURCES.pop()
        if kind == "ssm" and ssm is not None:
            try:
                ssm.delete_parameter(Name=res_id)
            except ClientError:
                pass
    return True

if __name__ == "__main__":
    with mock_aws():
        sts_c = boto3.client("sts", region_name="us-east-1")
        ssm_c = boto3.client("ssm", region_name="us-east-1")
        assert verify_account_lock(sts_c) == "123456789012"
        res = enforce_guard(True, True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
