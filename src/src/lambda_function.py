"""AWS Lambda entry point for Secret Sentinel.

Triggered by S3 ObjectCreated events on the uploads bucket. Scans the
new object and writes redacted findings to DynamoDB; if anything is
found, publishes an alert to SNS. Designed for the AWS free tier:
bounded read size, pay-per-request services only.
"""
import json
import os
import urllib.parse

import boto3

from scanner_core import scan_bytes

FINDINGS_TABLE = os.environ.get('FINDINGS_TABLE', 'secret-sentinel-findings')
ALERT_TOPIC_ARN = os.environ.get('ALERT_TOPIC_ARN', '')


def handler(event, context, s3=None, ddb=None, sns=None):
    """Process S3 event records. Clients are injectable for tests."""
    s3 = s3 or boto3.client('s3')
    ddb = ddb or boto3.resource('dynamodb')
    sns = sns or boto3.client('sns')
    table = ddb.Table(FINDINGS_TABLE)

    processed = []
    for record in event.get('Records', []):
        if record.get('eventName', '').startswith('ObjectRemoved'):
            continue
        bucket = record['s3']['bucket']['name']
        key = urllib.parse.unquote_plus(record['s3']['object']['key'])

        body = s3.get_object(Bucket=bucket, Key=key)['Body'].read()
        findings = scan_bytes(body)

        for f in findings:
            table.put_item(Item={
                'object': 's3://%s/%s' % (bucket, key),
                'rule_line': '%s#L%d' % (f['rule'], f['line']),
                'match_redacted': f['match_redacted'],
                'scanned_at': f['scanned_at'],
            })

        if findings and ALERT_TOPIC_ARN:
            sns.publish(
                TopicArn=ALERT_TOPIC_ARN,
                Subject='Secret Sentinel: %d finding(s) in %s' % (len(findings), key),
                Message=json.dumps({
                    'object': 's3://%s/%s' % (bucket, key),
                    'findings': len(findings),
                    'rules': sorted({f['rule'] for f in findings}),
                    'note': 'values redacted at scan time; nothing is stored in plaintext',
                }),
            )
        processed.append({'bucket': bucket, 'key': key, 'findings': len(findings)})

    return {'processed': processed}
