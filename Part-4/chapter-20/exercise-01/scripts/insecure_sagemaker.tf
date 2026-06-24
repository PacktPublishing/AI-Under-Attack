# Insecure AWS SageMaker Configuration
# This configuration demonstrates common security misconfigurations
# found in "quickstart" templates and vendor documentation examples.
#
# DO NOT USE IN PRODUCTION - For educational purposes only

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
# ISSUE #1: Overly Permissive IAM Role
# Using AmazonSageMakerFullAccess grants far more permissions than needed
# This violates the principle of least privilege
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
    Project = "NexaGuard"
    Environment = "production"
  }
}

# INSECURE: AmazonSageMakerFullAccess is too permissive
# Grants access to ALL SageMaker resources and many other AWS services
resource "aws_iam_role_policy_attachment" "sagemaker_full_access" {
  role       = aws_iam_role.sagemaker_role.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSageMakerFullAccess"
}

# =============================================================================
# ISSUE #2: Notebook Instance Without VPC or Encryption
# Missing: VPC configuration, KMS encryption, root access disabled
# =============================================================================

resource "aws_sagemaker_notebook_instance" "nexaguard_notebook" {
  name          = "nexaguard-dev-notebook"
  instance_type = "ml.t3.medium"
  role_arn      = aws_iam_role.sagemaker_role.arn

  # INSECURE: No VPC configuration - notebook is publicly accessible
  # Missing: subnet_id, security_groups
  
  # INSECURE: No encryption with customer-managed key
  # Missing: kms_key_id = aws_kms_key.sagemaker.arn
  
  # INSECURE: Root access enabled - allows privilege escalation
  root_access = "Enabled"
  
  # INSECURE: Direct internet access enabled
  # Should be: direct_internet_access = "Disabled"
  direct_internet_access = "Enabled"

  # INSECURE: No lifecycle configuration for security hardening
  # Missing: lifecycle_config_name

  tags = {
    Project = "NexaGuard"
    Environment = "production"
  }
}

# =============================================================================
# ISSUE #3: Training Job Without Network Isolation
# Missing: VPC config, inter-container encryption, volume encryption
# =============================================================================

resource "aws_sagemaker_training_job" "nexaguard_training" {
  training_job_name = "nexaguard-model-training"
  role_arn          = aws_iam_role.sagemaker_role.arn

  algorithm_specification {
    training_image = "123456789012.dkr.ecr.us-east-1.amazonaws.com/nexaguard-training:latest"
    training_input_mode = "File"
  }

  resource_config {
    instance_count  = 1
    instance_type   = "ml.m5.xlarge"
    volume_size_in_gb = 50
    # INSECURE: No volume encryption
    # Missing: volume_kms_key_id = aws_kms_key.sagemaker.arn
  }

  input_data_config {
    channel_name = "training"
    data_source {
      s3_data_source {
        s3_data_type = "S3Prefix"
        s3_uri       = "s3://nexaguard-training-data/datasets/"
      }
    }
  }

  output_data_config {
    s3_output_path = "s3://nexaguard-models/output/"
    # INSECURE: No output encryption
    # Missing: kms_key_id = aws_kms_key.sagemaker.arn
  }

  stopping_condition {
    max_runtime_in_seconds = 86400
  }

  # INSECURE: No VPC configuration for network isolation
  # Missing: vpc_config block
  
  # INSECURE: No inter-container traffic encryption
  # Missing: enable_inter_container_traffic_encryption = true

  # INSECURE: Network isolation disabled
  # Should be: enable_network_isolation = true (when appropriate)
}

# =============================================================================
# ISSUE #4: Model Without Encryption
# =============================================================================

resource "aws_sagemaker_model" "nexaguard_model" {
  name               = "nexaguard-inference-model"
  execution_role_arn = aws_iam_role.sagemaker_role.arn

  primary_container {
    image = "123456789012.dkr.ecr.us-east-1.amazonaws.com/nexaguard-inference:latest"
    model_data_url = "s3://nexaguard-models/output/model.tar.gz"
  }

  # INSECURE: No VPC configuration
  # Missing: vpc_config block

  tags = {
    Project = "NexaGuard"
  }
}

# =============================================================================
# ISSUE #5: Endpoint Without Data Capture or Encryption
# Missing: KMS encryption, data capture for monitoring
# =============================================================================

resource "aws_sagemaker_endpoint_configuration" "nexaguard_endpoint_config" {
  name = "nexaguard-endpoint-config"

  production_variants {
    variant_name           = "primary"
    model_name             = aws_sagemaker_model.nexaguard_model.name
    instance_type          = "ml.t2.medium"
    initial_instance_count = 1
  }

  # INSECURE: No KMS encryption for endpoint
  # Missing: kms_key_arn = aws_kms_key.sagemaker.arn

  # INSECURE: No data capture configuration for monitoring/auditing
  # Missing: data_capture_config block

  tags = {
    Project = "NexaGuard"
  }
}

resource "aws_sagemaker_endpoint" "nexaguard_endpoint" {
  name                 = "nexaguard-inference-endpoint"
  endpoint_config_name = aws_sagemaker_endpoint_configuration.nexaguard_endpoint_config.name

  tags = {
    Project = "NexaGuard"
    Environment = "production"
  }
}

# =============================================================================
# ISSUE #6: S3 Bucket Without Encryption or Access Logging
# =============================================================================

resource "aws_s3_bucket" "training_data" {
  bucket = "nexaguard-training-data"

  # INSECURE: No versioning for audit trail
  # INSECURE: No access logging
  # INSECURE: No server-side encryption configuration

  tags = {
    Project = "NexaGuard"
  }
}

# INSECURE: Public access not explicitly blocked
# Missing: aws_s3_bucket_public_access_block resource

# =============================================================================
# MISSING: CloudWatch Logging Configuration
# No audit logging for SageMaker API calls
# =============================================================================

# Missing: CloudWatch log group for SageMaker
# Missing: CloudTrail configuration for API auditing

# =============================================================================
# SUMMARY OF SECURITY ISSUES:
# 
# 1. IAM: AmazonSageMakerFullAccess is too permissive
# 2. Network: No VPC configuration - resources are publicly accessible
# 3. Encryption: No customer-managed KMS keys for data at rest
# 4. Access: Root access enabled on notebook instances
# 5. Isolation: No inter-container traffic encryption for training
# 6. Logging: No CloudWatch/CloudTrail audit logging
# 7. Storage: S3 bucket without encryption or access controls
# 
# Run Checkov to identify all issues:
#   checkov -f insecure_sagemaker.tf
# =============================================================================
