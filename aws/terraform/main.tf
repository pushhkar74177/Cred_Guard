# CredGuard Week 4 lab: one deliberately weak EC2 instance in your own account,
# with CloudTrail, CloudWatch Logs and (optionally) GuardDuty.
#
#   tofu init
#   tofu apply                              # ~3 min, then ./deploy.sh
#   tofu apply -var enable_guardduty=true   # on test day only (starts the 30-day trial)
#   tofu destroy                            # EVERY evening
#
# Everything is tagged Project=credguard. Nothing here is reachable from the
# internet except SSH from your own IP address.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 5.0" }
    http   = { source = "hashicorp/http", version = "~> 3.4" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "aws" {
  region  = var.region
  profile = var.profile
  default_tags {
    tags = { Project = "credguard" }
  }
}

data "aws_caller_identity" "me" {}
data "aws_region" "current" {}

# Your public IP, for the SSH rule (override with -var my_ip=1.2.3.4)
data "http" "my_ip" {
  url = "https://checkip.amazonaws.com"
}

locals {
  my_ip      = var.my_ip != "" ? var.my_ip : chomp(data.http.my_ip.response_body)
  ssh_cidrs  = length(var.ssh_cidrs) > 0 ? var.ssh_cidrs : ["${local.my_ip}/32"]
  account_id = data.aws_caller_identity.me.account_id
  trail_name = "credguard-trail"
  trail_arn  = "arn:aws:cloudtrail:${var.region}:${local.account_id}:trail/${local.trail_name}"
}

resource "random_id" "suffix" {
  byte_length = 4
}

# ------------------------------------------------------------------ network --

data "aws_vpc" "default" {
  default = true
}

resource "aws_security_group" "lab" {
  name        = "credguard-lab"
  description = "CredGuard lab: SSH from the owner IP only"
  vpc_id      = data.aws_vpc.default.id

  # SSH on 22 and on 443 (the server listens on both; see user_data). Many
  # campus networks block outgoing port 22 but not 443.
  dynamic "ingress" {
    for_each = [22, 443]
    content {
      description = "SSH from my IP(s), port ${ingress.value}"
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = local.ssh_cidrs
    }
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_key_pair" "lab" {
  key_name   = "credguard-lab"
  public_key = file(pathexpand(var.ssh_public_key))
}

# --------------------------------------------- the "customer data" bucket --

# New S3 buckets block all public access by default (since April 2023), so no
# separate public-access-block resources are needed.
resource "aws_s3_bucket" "data" {
  bucket        = "credguard-data-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_object" "dummy" {
  bucket  = aws_s3_bucket.data.id
  key     = "customers.csv"
  content = "id,name,email\n1,Test Person,test1@example.com\n2,Another Test,test2@example.com\n"
}

# ------------------------------------------------ instance role (the loot) --

resource "aws_iam_role" "instance" {
  name = "credguard-instance-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# Least privilege: read the dummy bucket, write CredGuard's own log group.
resource "aws_iam_role_policy" "instance" {
  name = "credguard-instance-policy"
  role = aws_iam_role.instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:ListBucket"], Resource = aws_s3_bucket.data.arn },
      { Effect = "Allow", Action = ["s3:GetObject"], Resource = "${aws_s3_bucket.data.arn}/*" },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
        Resource = "${aws_cloudwatch_log_group.alerts.arn}:*"
      },
    ]
  })
}

resource "aws_iam_instance_profile" "instance" {
  name = "credguard-instance-profile"
  role = aws_iam_role.instance.name
}

# ------------------------------------------------------------------ logging --

resource "aws_cloudwatch_log_group" "alerts" {
  name              = "/credguard/alerts"
  retention_in_days = 1
}

resource "aws_s3_bucket" "trail" {
  bucket        = "credguard-trail-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail.arn}/AWSLogs/${local.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "aws:SourceArn" = local.trail_arn
          }
        }
      },
    ]
  })
}

# Management events (who called which API, from which IP) plus S3 object reads
# on the dummy bucket only - the "used there" half of the story.
resource "aws_cloudtrail" "lab" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.trail.id
  include_global_service_events = true
  is_multi_region_trail         = false

  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.data.arn}/"]
    }
  }
  depends_on = [aws_s3_bucket_policy.trail]
}

# GuardDuty: off by default. Enabling starts the account's 30-day free trial;
# destroying the detector deletes its findings, so record them first.
resource "aws_guardduty_detector" "lab" {
  count  = var.enable_guardduty ? 1 : 0
  enable = true
}

# ----------------------------------------------------------------- instance --

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
  filter {
    name   = "architecture"
    values = ["x86_64"]
  }
}

resource "aws_instance" "lab" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.instance_type
  key_name               = aws_key_pair.lab.key_name
  iam_instance_profile   = aws_iam_instance_profile.instance.name
  vpc_security_group_ids = [aws_security_group.lab.id]
  user_data              = templatefile("${path.module}/user_data.sh.tftpl", { log_group = aws_cloudwatch_log_group.alerts.name })

  # The weakness under test: IMDSv1 allowed (no token needed), like the
  # Capital One server. Set imds_v1=false to test with IMDSv2 required.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = var.imds_v1 ? "optional" : "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 16
    volume_type = "gp3"
  }

  tags = { Name = "credguard-lab" }
}
