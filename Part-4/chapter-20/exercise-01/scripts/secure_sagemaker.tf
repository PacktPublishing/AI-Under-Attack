# Secure AWS SageMaker Configuration
# This configuration demonstrates security best practices
# based on Chapter 20 recommendations.
#
# Compare with insecure_sagemaker.tf to see the differences

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

# =============================================================================
# VPC Configuration for Network Isolation
# =============================================================================

resource "aws_vpc" "ml_vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name    = "nexaguard-ml-vpc"
    Project = "NexaGuard"
  }
}

resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.ml_vpc.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = "us-east-1a"
  map_public_ip_on_launch = false

  tags = {
    Name    = "nexaguard-ml-private"
    Project = "NexaGuard"
  }
}

resource "aws_security_group" "sagemaker" {
  name        = "nexaguard-sagemaker-sg"
  description = "Security group for NexaGuard SageMaker resources"
  vpc_id      = aws_vpc.ml_vpc.id

  # Only allow HTTPS traffic from within VPC
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.ml_vpc.cidr_block]
    description = "HTTPS from VPC"
  }

  # Restrict egress to necessary endpoints only
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # In production, use VPC endpoints
    description = "HTTPS outbound"
  }

  tags = {
    Name    = "nexaguard-sagemaker-sg"
    Project = "NexaGuard"
  }
}

# =============================================================================
# KMS Key for Encryption
# =============================================================================

resource "aws_kms_key" "sagemaker" {
  description             = "KMS key for NexaGuard SageMaker encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true  # SECURE: Enable automatic key rotation

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "Enable IAM User Permissions"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "Allow SageMaker Service"
        Effect = "Allow"
        Principal = {
          Service = "sagemaker.amazonaws.com"
        }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:GenerateDataKey*"
        ]
        Resource = "*"
      }
    ]
  })

  tags = {
    Name    = "nexaguard-sagemaker-kms"
    Project = "NexaGuard"
  }
}

resource "aws_kms_alias" "sagemaker" {
  name          = "alias/nexaguard-sagemaker"
  target_key_id = aws_kms_key.sagemaker.key_id
}

data "aws_caller_identity" "current" {}

# =============================================================================
# SECURE: Least Privilege IAM Role
# =============================================================================

resource "aws_iam_role" "sagemaker_role" {
  name = "nexaguard-sagemaker-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = {
        Service = "sagemaker.amazonaws.com"
      }
    }]
  })

  tags = {
    Project     = "NexaGuard"
    Environment = "production"
  }
}

# SECURE: Custom least-privilege policy instead of AmazonSageMakerFullAccess
resource "aws_iam_policy" "sagemaker_least_privilege" {
  name        = "nexaguard-sagemaker-policy"
  description = "Least privilege policy for NexaGuard SageMaker"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "S3Access"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject",
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.training_data.arn,
          "${aws_s3_bucket.training_data.arn}/*",
          aws_s3_bucket.model_artifacts.arn,
          "${aws_s3_bucket.model_artifacts.arn}/*"
        ]
      },
      {
        Sid    = "KMSAccess"
        Effect = "Allow"
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:GenerateDataKey*"
        ]
        Resource = aws_kms_key.sagemaker.arn
      },
      {
        Sid    = "CloudWatchLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:log-group:/aws/sagemaker/*"
      },
      {
        Sid    = "ECRAccess"
        Effect = "Allow"
        Action = [
          "ecr:GetDownloadUrlForLayer",
          "ecr:BatchGetImage",
          "ecr:BatchCheckLayerAvailability"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:ResourceAccount" = data.aws_caller_identity.current.account_id
          }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "sagemaker_least_privilege" {
  role       = aws_iam_role.sagemaker_role.name
  policy_arn = aws_iam_policy.sagemaker_least_privilege.arn
}

# =============================================================================
# SECURE: Notebook Instance with All Security Controls
# =============================================================================

resource "aws_sagemaker_notebook_instance" "nexaguard_notebook" {
  name          = "nexaguard-dev-notebook"
  instance_type = "ml.t3.medium"
  role_arn      = aws_iam_role.sagemaker_role.arn

  # SECURE: VPC configuration
  subnet_id       = aws_subnet.private.id
  security_groups = [aws_security_group.sagemaker.id]

  # SECURE: Customer-managed encryption
  kms_key_id = aws_kms_key.sagemaker.arn

  # SECURE: Root access disabled
  root_access = "Disabled"

  # SECURE: Direct internet access disabled
  direct_internet_access = "Disabled"

  # SECURE: Lifecycle configuration for additional hardening
  lifecycle_config_name = aws_sagemaker_notebook_instance_lifecycle_configuration.secure_config.name

  tags = {
    Project     = "NexaGuard"
    Environment = "production"
  }
}

resource "aws_sagemaker_notebook_instance_lifecycle_configuration" "secure_config" {
  name = "nexaguard-secure-lifecycle"

  on_start = base64encode(<<-EOF
    #!/bin/bash
    # Security hardening on notebook start
    
    # Disable Jupyter terminal access
    echo "c.NotebookApp.terminals_enabled = False" >> /home/ec2-user/.jupyter/jupyter_notebook_config.py
    
    # Set up security headers
    echo "c.NotebookApp.tornado_settings = {'headers': {'Content-Security-Policy': \"frame-ancestors 'self'\"}}" >> /home/ec2-user/.jupyter/jupyter_notebook_config.py
    
    # Restart Jupyter to apply changes
    sudo systemctl restart jupyter-server
  EOF
  )
}

# =============================================================================
# SECURE: S3 Buckets with Encryption and Access Controls
# =============================================================================

resource "aws_s3_bucket" "training_data" {
  bucket = "nexaguard-training-data-${data.aws_caller_identity.current.account_id}"

  tags = {
    Project     = "NexaGuard"
    Environment = "production"
    DataClass   = "Confidential"
  }
}

# SECURE: Server-side encryption with customer-managed key
resource "aws_s3_bucket_server_side_encryption_configuration" "training_data" {
  bucket = aws_s3_bucket.training_data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.sagemaker.arn
    }
    bucket_key_enabled = true
  }
}

# SECURE: Block public access
resource "aws_s3_bucket_public_access_block" "training_data" {
  bucket = aws_s3_bucket.training_data.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# SECURE: Enable versioning for audit trail
resource "aws_s3_bucket_versioning" "training_data" {
  bucket = aws_s3_bucket.training_data.id

  versioning_configuration {
    status = "Enabled"
  }
}

# SECURE: Enable access logging
resource "aws_s3_bucket_logging" "training_data" {
  bucket = aws_s3_bucket.training_data.id

  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "training-data-logs/"
}

resource "aws_s3_bucket" "model_artifacts" {
  bucket = "nexaguard-model-artifacts-${data.aws_caller_identity.current.account_id}"

  tags = {
    Project     = "NexaGuard"
    Environment = "production"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "model_artifacts" {
  bucket = aws_s3_bucket.model_artifacts.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.sagemaker.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "model_artifacts" {
  bucket = aws_s3_bucket.model_artifacts.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket" "access_logs" {
  bucket = "nexaguard-access-logs-${data.aws_caller_identity.current.account_id}"

  tags = {
    Project = "NexaGuard"
    Purpose = "Access Logging"
  }
}

# =============================================================================
# SECURE: CloudWatch Logging
# =============================================================================

resource "aws_cloudwatch_log_group" "sagemaker" {
  name              = "/aws/sagemaker/NexaGuard"
  retention_in_days = 90  # Retain logs for compliance

  kms_key_id = aws_kms_key.sagemaker.arn  # Encrypt logs

  tags = {
    Project = "NexaGuard"
  }
}

# =============================================================================
# SECURE: VPC Endpoints for Private Access
# =============================================================================

resource "aws_vpc_endpoint" "sagemaker_api" {
  vpc_id              = aws_vpc.ml_vpc.id
  service_name        = "com.amazonaws.us-east-1.sagemaker.api"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [aws_subnet.private.id]
  security_group_ids  = [aws_security_group.sagemaker.id]
  private_dns_enabled = true

  tags = {
    Name    = "nexaguard-sagemaker-api-endpoint"
    Project = "NexaGuard"
  }
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id       = aws_vpc.ml_vpc.id
  service_name = "com.amazonaws.us-east-1.s3"

  tags = {
    Name    = "nexaguard-s3-endpoint"
    Project = "NexaGuard"
  }
}

# =============================================================================
# SUMMARY OF SECURITY CONTROLS:
#
# 1. IAM: Custom least-privilege policy (not AmazonSageMakerFullAccess)
# 2. Network: VPC deployment with private subnet and security groups
# 3. Encryption: Customer-managed KMS keys for all data at rest
# 4. Access: Root access disabled, direct internet access disabled
# 5. Logging: CloudWatch logs enabled with encryption
# 6. Storage: S3 buckets with encryption, versioning, access logging
# 7. Endpoints: VPC endpoints for private API access
#
# Run Checkov to verify:
#   checkov -f secure_sagemaker.tf
# =============================================================================
