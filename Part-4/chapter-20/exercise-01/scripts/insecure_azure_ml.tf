# Insecure Azure Machine Learning Configuration
# This configuration demonstrates common security misconfigurations
# found in "quickstart" templates and vendor documentation examples.
#
# DO NOT USE IN PRODUCTION - For educational purposes only

terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
  }
}

provider "azurerm" {
  features {}
}

# =============================================================================
# Resource Group
# =============================================================================

resource "azurerm_resource_group" "nexaguard" {
  name     = "rg-nexaguard-ml-prod"
  location = "East US"
  
  tags = {
    Project     = "NexaGuard"
    Environment = "Production"
  }
}

# =============================================================================
# ISSUE #1: Storage Account Without Security Controls
# =============================================================================

resource "azurerm_storage_account" "ml_storage" {
  name                     = "nexaguardmlstorage"
  resource_group_name      = azurerm_resource_group.nexaguard.name
  location                 = azurerm_resource_group.nexaguard.location
  account_tier             = "Standard"
  account_replication_type = "LRS"

  # INSECURE: Public network access enabled
  # Should be: public_network_access_enabled = false
  public_network_access_enabled = true

  # INSECURE: HTTPS not enforced
  # Should be: enable_https_traffic_only = true
  enable_https_traffic_only = false

  # INSECURE: Shared key access enabled
  # Should be: shared_access_key_enabled = false (use Azure AD auth)
  shared_access_key_enabled = true

  # INSECURE: No customer-managed key
  # Missing: customer_managed_key block

  # INSECURE: Minimum TLS version not specified
  # Should be: min_tls_version = "TLS1_2"

  # INSECURE: No blob soft delete
  # Missing: blob_properties with delete_retention_policy

  tags = {
    Project = "NexaGuard"
  }
}

# =============================================================================
# ISSUE #2: Key Vault Without Proper Access Controls
# =============================================================================

resource "azurerm_key_vault" "ml_keyvault" {
  name                = "kv-nexaguard-ml"
  location            = azurerm_resource_group.nexaguard.location
  resource_group_name = azurerm_resource_group.nexaguard.name
  tenant_id           = data.azurerm_client_config.current.tenant_id
  sku_name            = "standard"

  # INSECURE: Soft delete disabled
  # Should be: soft_delete_retention_days = 90
  soft_delete_retention_days = 7

  # INSECURE: Purge protection disabled
  # Should be: purge_protection_enabled = true
  purge_protection_enabled = false

  # INSECURE: Public network access enabled
  # Should be: public_network_access_enabled = false
  public_network_access_enabled = true

  # INSECURE: No network ACLs
  # Missing: network_acls block with default_action = "Deny"

  tags = {
    Project = "NexaGuard"
  }
}

data "azurerm_client_config" "current" {}

# =============================================================================
# ISSUE #3: Application Insights Without Proper Configuration
# =============================================================================

resource "azurerm_application_insights" "ml_insights" {
  name                = "appi-nexaguard-ml"
  location            = azurerm_resource_group.nexaguard.location
  resource_group_name = azurerm_resource_group.nexaguard.name
  application_type    = "web"

  # INSECURE: No workspace-based configuration (classic mode)
  # Should use workspace_id for centralized logging

  # INSECURE: No data cap or sampling configured
  # May lead to unexpected costs and data exposure

  tags = {
    Project = "NexaGuard"
  }
}

# =============================================================================
# ISSUE #4: Machine Learning Workspace Without Security Controls
# =============================================================================

resource "azurerm_machine_learning_workspace" "nexaguard" {
  name                    = "mlw-nexaguard-prod"
  location                = azurerm_resource_group.nexaguard.location
  resource_group_name     = azurerm_resource_group.nexaguard.name
  application_insights_id = azurerm_application_insights.ml_insights.id
  key_vault_id            = azurerm_key_vault.ml_keyvault.id
  storage_account_id      = azurerm_storage_account.ml_storage.id

  # INSECURE: Public network access enabled
  # Should be: public_network_access_enabled = false
  public_network_access_enabled = true

  # INSECURE: High business impact disabled
  # Should be: high_business_impact = true for sensitive workloads
  high_business_impact = false

  # INSECURE: No customer-managed key
  # Missing: encryption block with key_vault_key_id

  # INSECURE: No managed network isolation
  # Missing: managed_network block

  identity {
    type = "SystemAssigned"
  }

  # INSECURE: No private endpoint
  # Missing: Private endpoint configuration

  # INSECURE: No diagnostic settings
  # Missing: azurerm_monitor_diagnostic_setting

  tags = {
    Project     = "NexaGuard"
    Environment = "Production"
  }
}

# =============================================================================
# ISSUE #5: Compute Instance Without Security Controls
# =============================================================================

resource "azurerm_machine_learning_compute_instance" "nexaguard_dev" {
  name                          = "ci-nexaguard-dev"
  machine_learning_workspace_id = azurerm_machine_learning_workspace.nexaguard.id
  virtual_machine_size          = "Standard_DS3_v2"

  # INSECURE: No SSH configuration restrictions
  # Should use: ssh block with admin disabled or key-based auth

  # INSECURE: No subnet configuration
  # Should be deployed in private subnet
  # Missing: subnet_resource_id

  # INSECURE: No idle shutdown
  # Missing: idle_time_before_shutdown_minutes

  # INSECURE: Local authentication enabled by default
  # Should use: local_auth_enabled = false

  tags = {
    Project = "NexaGuard"
  }
}

# =============================================================================
# ISSUE #6: Compute Cluster Without Security Controls
# =============================================================================

resource "azurerm_machine_learning_compute_cluster" "nexaguard_training" {
  name                          = "cc-nexaguard-training"
  machine_learning_workspace_id = azurerm_machine_learning_workspace.nexaguard.id
  location                      = azurerm_resource_group.nexaguard.location
  vm_size                       = "Standard_NC6"
  vm_priority                   = "Dedicated"

  scale_settings {
    min_node_count                       = 0
    max_node_count                       = 4
    scale_down_nodes_after_idle_duration = "PT30M"
  }

  # INSECURE: No subnet configuration
  # Should be deployed in private subnet
  # Missing: subnet_resource_id

  # INSECURE: Local authentication enabled
  # Should be: local_auth_enabled = false
  local_auth_enabled = true

  # INSECURE: No SSH restrictions
  # SSH should be disabled or restricted

  identity {
    type = "SystemAssigned"
  }

  tags = {
    Project = "NexaGuard"
  }
}

# =============================================================================
# ISSUE #7: Missing Private Endpoints
# =============================================================================

# MISSING: Private endpoint for ML workspace
# resource "azurerm_private_endpoint" "ml_workspace" { ... }

# MISSING: Private endpoint for storage account
# resource "azurerm_private_endpoint" "ml_storage" { ... }

# MISSING: Private endpoint for key vault
# resource "azurerm_private_endpoint" "ml_keyvault" { ... }

# =============================================================================
# ISSUE #8: Missing Diagnostic Settings
# =============================================================================

# MISSING: Diagnostic settings for ML workspace
# resource "azurerm_monitor_diagnostic_setting" "ml_workspace" { ... }

# MISSING: Log Analytics workspace for centralized logging
# resource "azurerm_log_analytics_workspace" "ml_logs" { ... }

# =============================================================================
# ISSUE #9: Missing Role Assignments (RBAC)
# =============================================================================

# INSECURE: No explicit RBAC configuration
# Relying on default permissions instead of least privilege
# Missing: azurerm_role_assignment resources with specific roles

# =============================================================================
# SUMMARY OF SECURITY ISSUES:
#
# 1. Network: Public network access enabled on all resources
# 2. Encryption: No customer-managed keys for data at rest
# 3. Storage: HTTPS not enforced, shared key access enabled
# 4. Key Vault: Short soft delete retention, no purge protection
# 5. Compute: No subnet isolation, local auth enabled
# 6. Logging: No diagnostic settings or centralized logging
# 7. Access: No private endpoints for any service
# 8. RBAC: No explicit role assignments
# 9. Compliance: High business impact flag not set
#
# Run Checkov to identify all issues:
#   checkov -f insecure_azure_ml.tf
# =============================================================================
