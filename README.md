# AWS Secret Sentinel

Event-driven serverless secret scanner for AWS (free tier). When a file
lands in an S3 bucket, a Lambda function scans it for leaked-looking
credentials (AWS keys, GitHub tokens, private key blocks, generic
`api_key = "..."` assignments), records **redacted** findings in
DynamoDB, and sends an SNS alert. Secrets are never stored in
plaintext - findings carry only a redacted preview and a SHA-256
fingerprint.

A cloud, event-driven extension of my local CLI
[secret-scanner](https://github.com/ar-yan9/secret-scanner).

## Architecture

```
S3 (uploads bucket)
  └─ ObjectCreated event
       └─ Lambda (python3.12, least-privilege role)
            ├─ DynamoDB  findings: object, rule#line, redacted match, scanned_at
            └─ SNS       alert when any finding exists
```

## Status

**Code complete, tested locally, not yet deployed.** The test suite runs
against moto (AWS service mocks): S3 object create -> handler -> DynamoDB
finding + SNS publish, plus scanner unit tests. Deploying is one
`terraform apply` on an AWS account (see below); everything stays inside
the free tier for light use.

## Deploy (AWS free tier)

```bash
pip install -r requirements.txt          # build machine only
cd src && zip -r ../dist/lambda.zip . && cd ..
cd terraform
terraform init
terraform apply -var region=ap-south-1
```

Then upload any file to the created `secret-sentinel-uploads` bucket;
findings appear in the `secret-sentinel-findings` DynamoDB table and an
SNS alert goes out if anything matches.

## Run the tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

## Limits

- Heuristic matching: findings need human review. This does not verify
  credentials, certify compliance, or prove a bucket is clean.
- Scans at most 5 MB per object (bounded for Lambda memory).
- Scan only buckets you are authorized to inspect.
