# AWS Secret Sentinel - all resources fit the AWS free tier
# (Lambda 1M requests/mo, DynamoDB 25 GB, SNS 1M publishes/mo, S3 5 GB).
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

variable "region" { default = "ap-south-1" }
variable "prefix" { default = "secret-sentinel" }
variable "lambda_zip" { default = "../dist/lambda.zip" }

provider "aws" { region = var.region }

resource "aws_s3_bucket" "uploads" { bucket = "${var.prefix}-uploads" }

resource "aws_dynamodb_table" "findings" {
  name         = "${var.prefix}-findings"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "object"
  range_key    = "rule_line"
  attribute { name = "object"    type = "S" }
  attribute { name = "rule_line" type = "S" }
}

resource "aws_sns_topic" "alerts" { name = "${var.prefix}-alerts" }

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals { type = "Service", identifiers = ["lambda.amazonaws.com"] }
  }
}

resource "aws_iam_role" "scanner" {
  name               = "${var.prefix}-scanner-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

# least privilege: read only the uploads bucket, write only our table, publish only our topic
data "aws_iam_policy_document" "scanner" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.uploads.arn}/*"]
  }
  statement {
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.findings.arn]
  }
  statement {
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
  statement {
    actions   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:aws:logs:*:*:*"]
  }
}

resource "aws_iam_role_policy" "scanner" {
  role   = aws_iam_role.scanner.id
  policy = data.aws_iam_policy_document.scanner.json
}

resource "aws_lambda_function" "scanner" {
  function_name    = "${var.prefix}-scanner"
  role             = aws_iam_role.scanner.arn
  handler          = "lambda_function.handler"
  runtime          = "python3.12"
  filename         = var.lambda_zip
  source_code_hash = filebase64sha256(var.lambda_zip)
  timeout          = 30
  memory_size      = 256
  environment {
    variables = {
      FINDINGS_TABLE  = aws_dynamodb_table.findings.name
      ALERT_TOPIC_ARN = aws_sns_topic.alerts.arn
    }
  }
}

resource "aws_lambda_permission" "allow_s3" {
  statement_id  = "AllowS3Invoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.scanner.function_name
  principal     = "s3.amazonaws.com"
  source_arn    = aws_s3_bucket.uploads.arn
}

resource "aws_s3_bucket_notification" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  lambda_function {
    lambda_function_arn = aws_lambda_function.scanner.arn
    events              = ["s3:ObjectCreated:*"]
  }
  depends_on = [aws_lambda_permission.allow_s3]
}
