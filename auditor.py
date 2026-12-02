
"""Read-only configuration review for general purpose S3 buckets and IAM users."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from botocore.exceptions import BotoCoreError, ClientError

ROOT = Path(__file__).resolve().parent
FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}
LEVELS = ("high", "medium", "low")


class MockProvider:
    """Read fixtures without creating an SDK session or resolving credentials."""

    def __init__(self, fixture):
        self.fixture = fixture

    def account_block(self):
        return self.fixture["account_block"]

    def buckets(self):
        yield from self.fixture["buckets"]

    def bucket_details(self, bucket):
        return bucket

    def users(self):
        yield from self.fixture["users"]

    def user_details(self, user):
        return user


class BotoProvider:
    def __init__(self, session):
        self.s3 = session.client("s3")
        self.control = session.client("s3control")
        self.iam = session.client("iam")
        self.sts = session.client("sts")

    @staticmethod
    def _lookup(operation, key, absent=(), default=None, **kwargs):
        try:
            return operation(**kwargs)[key]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent:
                return default
            raise

    def account_block(self):
        account = self.sts.get_caller_identity()["Account"]
        return self._lookup(
            self.control.get_public_access_block, "PublicAccessBlockConfiguration",
            absent=("NoSuchPublicAccessBlockConfiguration",), default={}, AccountId=account,
        )

    def buckets(self):
        for page in self.s3.get_paginator("list_buckets").paginate():
            for bucket in page["Buckets"]:
                yield {"name": bucket["Name"]}

    def bucket_details(self, bucket):
        name = bucket["name"]
        # The SDK's S3 redirect handler routes requests to the bucket's region.
        block = self._lookup(
            self.s3.get_public_access_block, "PublicAccessBlockConfiguration",
            absent=("NoSuchPublicAccessBlockConfiguration",), default={}, Bucket=name,
        )
        policy = self._lookup(
            self.s3.get_bucket_policy_status, "PolicyStatus",
            absent=("NoSuchBucketPolicy",), default={"IsPublic": False}, Bucket=name,
        )
        ownership = self._lookup(
            self.s3.get_bucket_ownership_controls, "OwnershipControls",
            absent=("OwnershipControlsNotFoundError", "NoSuchOwnershipControls"),
            default={"Rules": []}, Bucket=name,
        )
        acl = self.s3.get_bucket_acl(Bucket=name)["Grants"]
        return {
            "block": block,
            "public_policy": policy["IsPublic"],
            "acl_disabled": any(rule["ObjectOwnership"] == "BucketOwnerEnforced"
                                for rule in ownership["Rules"]),
            "public_acl": any(grant["Grantee"].get("URI") in PUBLIC_GROUPS for grant in acl),
        }

    def users(self):
        for page in self.iam.get_paginator("list_users").paginate():
            for user in page["Users"]:
                yield {"name": user["UserName"]}

    def user_details(self, user):
        name = user["name"]
        profile = self._lookup(
            self.iam.get_login_profile, "LoginProfile",
            absent=("NoSuchEntity",), UserName=name,
        )
        pages = self.iam.get_paginator("list_mfa_devices").paginate(UserName=name)
        return {"console": profile is not None, "mfa": any(page["MFADevices"] for page in pages)}


def risk(code, level, resource, detail, remediation):
    return {"control": code, "severity": level, "resource": resource,
            "evidence": detail, "remediation": remediation}


def evaluate_bucket(bucket, account_block):
    name = bucket["name"]
    effective = {flag: bool(bucket["block"].get(flag) or account_block.get(flag)) for flag in FLAGS}
    # The Block* flags prevent future grants. IgnorePublicAcls and
    # RestrictPublicBuckets can suppress existing ACL and policy paths.
    policy_exposure = bucket["public_policy"] and not effective["RestrictPublicBuckets"]
    acl_exposure = bucket["public_acl"] and not (
        bucket["acl_disabled"] or effective["IgnorePublicAcls"]
    )
    if policy_exposure or acl_exposure:
        yield risk("S3_PUBLIC_CONFIGURATION", "high", name,
                   {"public_policy_path": policy_exposure, "public_acl_path": acl_exposure},
                   "Validate the intended audience and remove unintended public grants.")
    if bucket["public_policy"] and not policy_exposure:
        yield risk("S3_RESTRICTED_PUBLIC_POLICY", "low", name,
                   {"restrict_public_buckets": True},
                   "Review the public policy and remove grants that are no longer required.")
    missing = [flag for flag in FLAGS if not effective[flag]]
    if missing:
        yield risk("S3_BLOCK_PUBLIC_ACCESS_GAP", "medium", name, {"disabled_flags": missing},
                   "Review policy requirements and enable applicable Block Public Access flags.")


def evaluate_user(user):
    if not user["mfa"]:
        yield risk("IAM_USER_MFA_MISSING", "high" if user["console"] else "medium", user["name"],
                   {"console_login_enabled": user["console"], "mfa_device_present": False},
                   "Enroll approved MFA for human users and review migration to federation or roles.")


def service_error(exc):
    if isinstance(exc, ClientError):
        return exc.response["Error"]["Code"]
    return type(exc).__name__


def audit(provider, mode):
    findings, errors = [], []
    collections = {"buckets": 0, "users": 0}
    try:
        account_block = provider.account_block()
    except (BotoCoreError, ClientError) as exc:
        account_block = None
        errors.append({"scope": "account_public_access_block", "error": service_error(exc)})

    inventories = (
        ("buckets", provider.buckets, provider.bucket_details),
        ("users", provider.users, provider.user_details),
    )
    for kind, inventory, collect in inventories:
        if kind == "buckets" and account_block is None:
            # Unknown account-level restrictions prevent an effective-status conclusion.
            continue
        try:
            for item in inventory():
                name = item["name"]
                try:
                    item = {**item, **collect(item)}
                    results = evaluate_bucket(item, account_block) if kind == "buckets" else evaluate_user(item)
                    findings.extend(results)
                    collections[kind] += 1
                except (BotoCoreError, ClientError) as exc:
                    errors.append({"scope": kind, "resource": name, "error": service_error(exc)})
        except (BotoCoreError, ClientError) as exc:
            errors.append({"scope": kind, "error": service_error(exc)})
    findings.sort(key=lambda entry: (LEVELS.index(entry["severity"]), entry["control"], entry["resource"]))
    counts = Counter(entry["severity"] for entry in findings)
    return {
        "schema_version": 1, "mode": mode, "status": "partial" if errors else "complete",
        "resources_audited": collections, "severity_counts": {level: counts[level] for level in LEVELS},
        "findings": findings, "collection_errors": errors,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--dry-run", action="store_true", help="Use the local mock provider (default)")
    modes.add_argument("--live", action="store_true", help="Opt in to read-only AWS SDK calls")
    parser.add_argument("--profile", help="AWS shared config profile for live mode")
    parser.add_argument("--fixture", type=Path, help="Override the offline fixture")
    parser.add_argument("--output", type=Path, default=ROOT / "output" / "audit.json")
    args = parser.parse_args(argv)
    if (args.profile and not args.live) or (args.fixture and args.live):
        parser.error("--profile requires --live and --fixture requires offline mode")
    try:
        if args.live:
            import boto3

            provider = BotoProvider(boto3.Session(profile_name=args.profile))
        else:
            fixture = args.fixture or ROOT / "data" / "inventory.json"
            provider = MockProvider(json.loads(fixture.read_text(encoding="utf-8")))
        report = audit(provider, "live" if args.live else "dry-run")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    except (OSError, ValueError, TypeError, KeyError, BotoCoreError, ClientError) as exc:
        message = service_error(exc) if isinstance(exc, (BotoCoreError, ClientError)) else str(exc)
        parser.exit(2, f"error: {message}\n")
    print(f"{report['status'].title()} audit with {len(report['findings'])} finding(s) in {args.output}")
    return 2 if report["collection_errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
