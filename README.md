# AWS Cloud Security Auditor

A read-only cloud posture review for general purpose S3 buckets and IAM users. Its default mock provider runs the same control rules as the Boto3 provider with local synthetic data.

```mermaid
flowchart LR
    A[Offline inventory JSON] --> B[Mock provider]
    C[Opt-in AWS SDK session] --> D[Boto3 provider]
    B --> E[Public access and MFA controls]
    D --> E
    D --> F[Collection errors]
    E --> G[Severity-ranked JSON audit]
    F --> G
```

## Run locally

The demo uses Python 3.14 and bundled synthetic data. Run these commands from this repository in PowerShell.

```powershell
python -m venv .venv
$python = ".venv/Scripts/python.exe"
& $python -m pip install --upgrade pip==26.3
& $python -m pip install -r requirements.txt -r requirements-dev.txt
& $python auditor.py --dry-run
```

On Linux or macOS, use `.venv/bin/python` for the commands below.

## Verify and reproduce

```powershell
& $python -m pip check
& $python -m unittest discover -s tests -v
& $python -m bandit -r auditor.py tests
& $python -m pip_audit --strict
```

The dependency audit queries public vulnerability advisories for the packages installed in the environment. GitHub Actions runs the same checks, compares generated reports with the checked-in samples, and archives passing synthetic reports as workflow artifacts. See [security CI](.github/workflows/security-ci.yml).

## Controls and evidence

| Control | Interpretation |
| --- | --- |
| `S3_PUBLIC_CONFIGURATION` | High. The bucket policy or ACL presents a public path under the collected settings. |
| `S3_BLOCK_PUBLIC_ACCESS_GAP` | Medium. One or more effective public access block flags are disabled. |
| `S3_RESTRICTED_PUBLIC_POLICY` | Low. AWS flags the policy as public and RestrictPublicBuckets suppresses its public path. |
| `IAM_USER_MFA_MISSING` | High for console-enabled IAM users, medium for IAM users without a console login profile. |

The bucket evaluation combines account and bucket settings. Bucket owner enforced ownership disables ACLs. The two preventive Block flags affect requests that would create public grants. IgnorePublicAcls and RestrictPublicBuckets address existing grants. [Amazon S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)

The [synthetic result](sample-reports/audit.json) covers four buckets and four users with seven findings. The CLI writes to `output/audit.json` by default. `--fixture` selects another local inventory and `--output` sets the destination. Collection errors produce a partial report and exit code 2. A completed audit returns 0 even when findings exist.

## Live provider

Pass `--live` to enable read-only AWS queries with the standard Boto3 credential chain. `--profile` selects a profile when needed. Configure a permitted AWS region and use temporary credentials for an authorized audit role. The [audit policy](policies/audit-read-only.json) uses the read actions needed by the tool. For a scoped inventory, narrow the bucket and IAM user ARNs. Account-level controls and inventory listing require a wildcard resource. STS GetCallerIdentity retrieves the active account ID without an explicit permission grant. [AWS S3 permissions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html) · [AWS IAM permissions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html) · [AWS STS GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)

The scope covers bucket-level configuration and IAM device enrollment. Object ACLs, access points, organization controls, IAM Identity Center, the root principal and authentication enforcement need separate checks. A public configuration is a review signal. Effective exposure also depends on other controls. Automated tests use local fixtures and unsigned SDK clients with Botocore Stubber.

## Development disclosure

OpenAI Codex assisted with implementation, documentation, and test development. Verification used synthetic data and local test doubles.
