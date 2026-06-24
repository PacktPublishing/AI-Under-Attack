# Insecure Google Vertex AI Configuration
# This configuration demonstrates common security misconfigurations
# found in "quickstart" templates and vendor documentation examples.
#
# DO NOT USE IN PRODUCTION - For educational purposes only

terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = "us-central1"
}

variable "project_id" {
  description = "GCP Project ID"
  type        = string
  default     = "nexaguard-prod"
}

# =============================================================================
# ISSUE #1: Overly Permissive Service Account
# Using aiplatform.admin grants far more permissions than needed
# =============================================================================

resource "google_service_account" "vertex_ai_sa" {
  account_id   = "nexaguard-vertex-ai"
  display_name = "NexaGuard Vertex AI Service Account"
  project      = var.project_id
}

# INSECURE: Admin role is too permissive
# Should use custom role with minimum required permissions
resource "google_project_iam_member" "vertex_ai_admin" {
  project = var.project_id
  role    = "roles/aiplatform.admin"
  member  = "serviceAccount:${google_service_account.vertex_ai_sa.email}"
}

# INSECURE: Additional overly broad permissions
resource "google_project_iam_member" "storage_admin" {
  project = var.project_id
  role    = "roles/storage.admin"
  member  = "serviceAccount:${google_service_account.vertex_ai_sa.email}"
}

# =============================================================================
# ISSUE #2: Vertex AI Endpoint Without Private Service Connect
# Endpoint is publicly accessible without network isolation
# =============================================================================

resource "google_vertex_ai_endpoint" "nexaguard_endpoint" {
  name         = "nexaguard-inference-endpoint"
  display_name = "NexaGuard Inference Endpoint"
  location     = "us-central1"
  
  # INSECURE: No network configuration
  # Missing: network = google_compute_network.private.id
  # This means the endpoint is publicly accessible

  # INSECURE: No customer-managed encryption key
  # Missing: encryption_spec block with kms_key_name

  labels = {
    project     = "nexaguard"
    environment = "production"
  }
}

# =============================================================================
# ISSUE #3: Vertex AI Dataset Without Encryption
# =============================================================================

resource "google_vertex_ai_dataset" "training_dataset" {
  display_name = "nexaguard-training-data"
  region       = "us-central1"
  
  metadata_schema_uri = "gs://google-cloud-aiplatform/schema/dataset/metadata/tabular_1.0.0.yaml"

  # INSECURE: No customer-managed encryption key
  # Missing: encryption_spec block

  labels = {
    project = "nexaguard"
  }
}

# =============================================================================
# ISSUE #4: GCS Bucket Without Proper Security Controls
# =============================================================================

resource "google_storage_bucket" "model_artifacts" {
  name     = "nexaguard-model-artifacts"
  location = "US"
  
  # INSECURE: Using multi-region instead of specific region
  # May violate data residency requirements

  # INSECURE: No uniform bucket-level access
  uniform_bucket_level_access = false

  # INSECURE: No versioning for audit trail
  versioning {
    enabled = false
  }

  # INSECURE: No customer-managed encryption key
  # Missing: encryption block with default_kms_key_name

  # INSECURE: No retention policy
  # Missing: retention_policy block

  # INSECURE: Public access not prevented
  # Missing: public_access_prevention = "enforced"

  labels = {
    project = "nexaguard"
  }
}

# =============================================================================
# ISSUE #5: No VPC Service Controls
# Missing security perimeter around AI Platform services
# =============================================================================

# MISSING: google_access_context_manager_service_perimeter
# VPC Service Controls should restrict API access to authorized networks
# This is critical for preventing data exfiltration

# =============================================================================
# ISSUE #6: Notebook Instance Without Security Controls
# =============================================================================

resource "google_notebooks_instance" "nexaguard_notebook" {
  name     = "nexaguard-dev-notebook"
  location = "us-central1-a"
  
  machine_type = "n1-standard-4"

  vm_image {
    project      = "deeplearning-platform-release"
    image_family = "tf-latest-gpu"
  }

  # INSECURE: Public IP enabled
  no_public_ip = false
  
  # INSECURE: No proxy mode for secure access
  # Should use: no_proxy_access = false with proper IAP configuration
  
  # INSECURE: No customer-managed encryption
  # Missing: kms_key = google_kms_crypto_key.notebook_key.id

  # INSECURE: No disk encryption
  # Missing: disk_encryption = "CMEK"

  # INSECURE: No metadata protection
  metadata = {
    # Missing: block-project-ssh-keys = "true"
  }

  labels = {
    project = "nexaguard"
  }
}

# =============================================================================
# ISSUE #7: Missing Audit Logging Configuration
# =============================================================================

# MISSING: google_project_iam_audit_config for aiplatform.googleapis.com
# All Vertex AI API calls should be logged for security monitoring

# MISSING: Cloud Logging sink for Vertex AI audit logs
# Logs should be exported to SIEM for security analysis

# =============================================================================
# ISSUE #8: Missing Private Connectivity
# =============================================================================

# MISSING: Private Service Connect endpoint for Vertex AI
# resource "google_compute_global_address" "vertex_ai_psc" { ... }
# resource "google_compute_global_forwarding_rule" "vertex_ai_psc" { ... }

# =============================================================================
# SUMMARY OF SECURITY ISSUES:
# 
# 1. IAM: aiplatform.admin and storage.admin roles are too permissive
# 2. Network: No Private Service Connect - endpoints are publicly accessible
# 3. Encryption: No customer-managed encryption keys (CMEK)
# 4. VPC: No VPC Service Controls perimeter
# 5. Logging: No audit logging configuration
# 6. Storage: GCS bucket without versioning, retention, or public access prevention
# 7. Notebooks: Public IP enabled, no disk encryption
# 8. Data Residency: Multi-region storage may violate requirements
#
# Run Checkov to identify all issues:
#   checkov -f insecure_vertex_ai.tf
# =============================================================================
