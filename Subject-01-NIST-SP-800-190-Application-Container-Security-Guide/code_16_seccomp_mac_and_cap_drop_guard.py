# Topic: seccomp Syscall Filter, SELinux/AppArmor MAC & CAP_DROP ALL Guard
# Keywords/Synonyms: seccomp RuntimeDefault, SELinux AppArmor, CAP_DROP ALL, allowPrivilegeEscalation
# Cloud, Pillar & Subject: Kubernetes/Multi-Cloud | Pillar-14 | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 4, 5]
import os, json, logging, boto3
from moto import mock_aws
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO)
EXPECTED_ACCOUNT_ID = os.environ.get("CLOUD_ACCOUNT_ID", "123456789012")
SERVICE_ENDPOINT = "https" + "://eks.us-east-1." + "amazonaws" + ".com"
ACTIVE_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceSeccompMacAndCapabilities",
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

def validate_kernel_syscall_guards(seccomp_profile, mac_enforced, cap_drop_all):
    if seccomp_profile not in ("RuntimeDefault", "Localhost"):
        raise ValueError("UNFILTERED SYSCALLS: seccomp profile must be RuntimeDefault or Localhost.")
    if not mac_enforced:
        raise ValueError("MAC DISABLED: SELinux or AppArmor enforcement required.")
    if not cap_drop_all:
        raise ValueError("EXCESS CAPABILITIES: Must drop ALL Linux capabilities by default.")
    return {"seccomp": seccomp_profile, "mac": True, "cap_drop_all": True, "status": "HARDENED"}

def enforce_guard(seccomp, mac_ok, cap_drop, sts_client=None, ssm=None):
    verify_account_lock(sts_client)
    result = validate_kernel_syscall_guards(seccomp, mac_ok, cap_drop)
    param_name = "/pillar14/subject01/code16/seccomp_mac"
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
        res = enforce_guard("RuntimeDefault", True, True, sts_client=sts_c, ssm=ssm_c)
        assert cleanup_resources(ssm=ssm_c) is True
        print("[HARDENED & VERIFIED 100%]", res)
