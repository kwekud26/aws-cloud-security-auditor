
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import boto3
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from auditor import BotoProvider, MockProvider, ROOT, audit, evaluate_bucket, main


class AuditTests(unittest.TestCase):
    def test_dry_run_never_constructs_sdk_session(self):
        with TemporaryDirectory() as directory, patch("boto3.Session") as session:
            target = Path(directory) / "audit.json"
            self.assertEqual(main(["--dry-run", "--output", str(target)]), 0)
            report = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(report["severity_counts"], {"high": 3, "medium": 3, "low": 1})
            session.assert_not_called()

    def test_account_level_blocks_existing_public_configuration(self):
        item = {"name": "fictional-example", "block": {}, "public_policy": True,
                "public_acl": True, "acl_disabled": False}
        rows = list(evaluate_bucket(item, {"IgnorePublicAcls": True, "RestrictPublicBuckets": True}))
        self.assertEqual([row["control"] for row in rows],
                         ["S3_RESTRICTED_PUBLIC_POLICY", "S3_BLOCK_PUBLIC_ACCESS_GAP"])

    def test_prospective_flags_and_acl_disabled(self):
        item = {"name": "fictional-example", "block": {"BlockPublicAcls": True, "BlockPublicPolicy": True},
                "public_policy": True, "public_acl": True, "acl_disabled": True}
        finding = next(evaluate_bucket(item, {}))
        self.assertEqual(finding["evidence"], {"public_policy_path": True, "public_acl_path": False})

    def test_account_api_denial_retains_iam_audit(self):
        provider = MockProvider(json.loads((ROOT / "data/inventory.json").read_text(encoding="utf-8")))
        provider.account_block = Mock(side_effect=ClientError({"Error": {"Code": "AccessDenied"}}, "Get"))
        report = audit(provider, "dry-run")
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["resources_audited"], {"buckets": 0, "users": 4})
        self.assertEqual(report["collection_errors"][0]["error"], "AccessDenied")

    def test_lookup_only_converts_expected_missing_configuration(self):
        operation = Mock(side_effect=ClientError({"Error": {"Code": "NoSuchBucketPolicy"}}, "Get"))
        self.assertEqual(BotoProvider._lookup(operation, "PolicyStatus", ("NoSuchBucketPolicy",), {}), {})
        with self.assertRaises(ClientError):
            BotoProvider._lookup(operation, "PolicyStatus", ("NoSuchBucket",), {})

    def test_stubbed_s3_policy_acl_and_ownership_collection(self):
        from botocore import UNSIGNED
        from botocore.config import Config

        sdk = boto3.client("s3", region_name="us-east-1", config=Config(signature_version=UNSIGNED))
        session = Mock()
        session.client.return_value = sdk
        provider = BotoProvider(session)
        name = "fictional-audit-bucket"
        params = {"Bucket": name}
        with Stubber(sdk) as stub:
            stub.add_response("list_buckets", {"Buckets": [{"Name": name}]}, {})
            stub.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                  expected_params=params)
            stub.add_response("get_bucket_policy_status", {"PolicyStatus": {"IsPublic": True}}, params)
            ownership = {"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}}
            stub.add_response("get_bucket_ownership_controls", ownership, params)
            grant = {"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                     "Permission": "READ"}
            stub.add_response("get_bucket_acl", {"Grants": [grant]}, params)
            bucket, = provider.buckets()
            self.assertEqual(provider.bucket_details(bucket), {
                "block": {}, "public_policy": True, "public_acl": True, "acl_disabled": True,
            })
            stub.assert_no_pending_responses()

    def test_stubbed_iam_pagination_and_key_only_user(self):
        from botocore import UNSIGNED
        from botocore.config import Config

        # An unsigned stubbed client uses neither credentials nor an HTTP endpoint.
        sdk = boto3.client("iam", region_name="us-east-1", config=Config(signature_version=UNSIGNED))
        session = Mock()
        session.client.return_value = sdk
        provider = BotoProvider(session)
        with Stubber(sdk) as stub:
            stub.add_response("list_users", {"Users": [], "IsTruncated": True, "Marker": "next"}, {})
            stub.add_response("list_users", {"Users": [], "IsTruncated": False}, {"Marker": "next"})
            stub.add_client_error("get_login_profile", "NoSuchEntity", expected_params={"UserName": "robot"})
            stub.add_response("list_mfa_devices", {"MFADevices": []}, {"UserName": "robot"})
            self.assertEqual(list(provider.users()), [])
            self.assertEqual(provider.user_details({"name": "robot"}), {"console": False, "mfa": False})
            stub.assert_no_pending_responses()
