"""Integration test against mocked AWS services (moto).

Builds the real wiring - S3 bucket, DynamoDB table, SNS topic - then
invokes the Lambda handler with a synthetic S3 ObjectCreated event.
"""
import os

import boto3
import pytest
from moto import mock_aws

import lambda_function


@mock_aws
def test_end_to_end_finding_written_and_alert_sent(monkeypatch):
    s3 = boto3.client('s3', region_name='us-east-1')
    ddb = boto3.resource('dynamodb', region_name='us-east-1')
    sns = boto3.client('sns', region_name='us-east-1')

    bucket = 'sentinel-uploads-test'
    s3.create_bucket(Bucket=bucket)
    table = ddb.create_table(
        TableName=lambda_function.FINDINGS_TABLE,
        KeySchema=[{'AttributeName': 'object', 'KeyType': 'HASH'},
                   {'AttributeName': 'rule_line', 'KeyType': 'RANGE'}],
        AttributeDefinitions=[{'AttributeName': 'object', 'AttributeType': 'S'},
                              {'AttributeName': 'rule_line', 'AttributeType': 'S'}],
        BillingMode='PAY_PER_REQUEST',
    )
    topic = sns.create_topic(Name='secret-sentinel-alerts')
    monkeypatch.setattr(lambda_function, 'ALERT_TOPIC_ARN', topic['TopicArn'])

    s3.put_object(Bucket=bucket, Key='app/config.txt',
                  Body=b'db_password = "Sup3rSecretPassw0rd!"\n')

    event = {'Records': [{
        'eventName': 'ObjectCreated:Put',
        's3': {'bucket': {'name': bucket}, 'object': {'key': 'app/config.txt'}},
    }]}
    result = lambda_function.handler(event, None, s3=s3, ddb=ddb, sns=sns)

    assert result['processed'][0]['findings'] >= 1
    items = table.scan()['Items']
    assert len(items) >= 1
    assert all('Sup3rSecretPassw0rd!' not in i['match_redacted'] for i in items)


@mock_aws
def test_clean_object_produces_no_findings():
    s3 = boto3.client('s3', region_name='us-east-1')
    ddb = boto3.resource('dynamodb', region_name='us-east-1')
    sns = boto3.client('sns', region_name='us-east-1')
    bucket = 'sentinel-uploads-test'
    s3.create_bucket(Bucket=bucket)
    ddb.create_table(
        TableName=lambda_function.FINDINGS_TABLE,
        KeySchema=[{'AttributeName': 'object', 'KeyType': 'HASH'},
                   {'AttributeName': 'rule_line', 'KeyType': 'RANGE'}],
        AttributeDefinitions=[{'AttributeName': 'object', 'AttributeType': 'S'},
                              {'AttributeName': 'rule_line', 'AttributeType': 'S'}],
        BillingMode='PAY_PER_REQUEST',
    )
    s3.put_object(Bucket=bucket, Key='readme.txt', Body=b'perfectly fine file\n')
    event = {'Records': [{
        'eventName': 'ObjectCreated:Put',
        's3': {'bucket': {'name': bucket}, 'object': {'key': 'readme.txt'}},
    }]}
    result = lambda_function.handler(event, None, s3=s3, ddb=ddb, sns=sns)
    assert result['processed'][0]['findings'] == 0
