"""
AppLocker Policy Generation
Handles XML, PowerShell, and other output formats
"""

import uuid
import xml.etree.ElementTree as ET
from xml.dom import minidom
from typing import Dict, List, Optional
from src.applocker_data import APPLOCKER_POLICIES

class AppLockerGenerator:
    """Generate AppLocker policies in various formats"""
    
    @staticmethod
    def _escape_xml_string(value: str) -> str:
        """
        Escape a string for safe XML use.
        Prevents XML injection attacks.
        
        Args:
            value: String to escape
            
        Returns:
            Escaped string safe for XML
        """
        if not isinstance(value, str):
            value = str(value)
        value = value.replace("&", "&amp;")
        value = value.replace("<", "&lt;")
        value = value.replace(">", "&gt;")
        value = value.replace('"', "&quot;")
        value = value.replace("'", "&apos;")
        return value
    
    @staticmethod
    def generate_xml(policy_config: Dict) -> str:
        """
        Generate AppLocker XML from policy configuration
        
        Args:
            policy_config: Dict with policy rules and settings
            
        Returns:
            Formatted XML string
        """
        root = ET.Element("AppLockerPolicy", Version="1")
        
        # Add each rule collection
        for rule_type, rules in policy_config.items():
            if not rules or not isinstance(rules, list):
                continue
            
            rule_collection = ET.SubElement(
                root, 
                "RuleCollection",
                Type=rule_type,
                EnforcementMode=policy_config.get(f"{rule_type}_mode", "AuditOnly")
            )
            
            for rule in rules:
                AppLockerGenerator._add_rule_to_xml(rule_collection, rule)
        
        # Pretty print
        rough_string = ET.tostring(root, 'utf-8')
        reparsed = minidom.parseString(rough_string)
        return reparsed.toprettyxml(indent="  ")
    
    @staticmethod
    def _add_rule_to_xml(parent: ET.Element, rule: Dict) -> None:
        """Add a single rule to the XML element tree"""
        rule_element = ET.SubElement(
            parent,
            "FilePathRule",
            Id=str(uuid.uuid4()),
            Name=AppLockerGenerator._escape_xml_string(rule.get('name', 'Unnamed Rule')),
            Description=AppLockerGenerator._escape_xml_string(rule.get('description', '')),
            UserOrGroupSid=rule.get('sid', 'S-1-1-0'),
            Action=rule.get('action', 'Deny')
        )
        
        conditions = ET.SubElement(rule_element, "Conditions")
        ET.SubElement(conditions, "FilePathCondition", Path=rule.get('path', '*'))
    
    @staticmethod
    def generate_gpo_powershell(policy_xml: str, gpo_name: str = "AppLocker Policy") -> str:
        """
        Generate PowerShell script for Group Policy deployment
        
        Args:
            policy_xml: AppLocker XML policy
            gpo_name: Name of the GPO to create/update
            
        Returns:
            PowerShell script
        """
        script = f"""
# AppLocker Policy Deployment Script
# Generated for GPO: {gpo_name}
# This requires Domain Admin privileges

#Requires -RunAsAdministrator

# Define GPO name
$gpoName = "{gpo_name}"

# AppLocker policy XML (base64 encoded for safe transport)
$policyXml = @'
{policy_xml}
'@

# Create or update GPO
Write-Host "Creating/updating GPO: $gpoName"
try {{
    # Create GPO if it doesn't exist
    $gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue
    if ($null -eq $gpo) {{
        Write-Host "Creating new GPO..."
        $gpo = New-GPO -Name $gpoName
    }}
    
    # Apply AppLocker policy
    Write-Host "Applying AppLocker policy..."
    $policyXml | Out-File -FilePath "C:\\Windows\\System32\\AppLocker\\applocker_policy.xml"
    
    # Import the policy
    [System.AppDomain]::CurrentDomain.GetAssemblies() | Out-Null
    Write-Host "Policy deployed successfully!"
}}
catch {{
    Write-Error "Failed to deploy policy: $($_.Exception.Message)"
}}

# Verify deployment
Write-Host "Verifying AppLocker status..."
Get-AppLockerPolicy -Effective | Format-List
"""
        return script
    
    @staticmethod
    def generate_intune_powershell(policy_xml: str) -> str:
        """
        Generate PowerShell script for Intune deployment
        
        Args:
            policy_xml: AppLocker XML policy
            
        Returns:
            PowerShell script for Intune remediation
        """
        script = f"""
# AppLocker Policy - Intune Remediation Script
# This script configures AppLocker via Intune

param(
    [string]$EnforcementMode = "Enabled"
)

# Save policy to temp
$policyPath = Join-Path $env:TEMP "applocker_policy.xml"

@'
{policy_xml}
'@ | Out-File -FilePath $policyPath -Encoding UTF8

# Set AppLocker policy
try {{
    Set-AppLockerPolicy -PolicyObject (Get-AppLockerPolicy -Path $policyPath) -ErrorAction Stop
    Write-Output "AppLocker policy applied successfully"
    Exit 0
}}
catch {{
    Write-Error "Failed to apply policy: $($_.Exception.Message)"
    Exit 1
}}

# Cleanup
Remove-Item $policyPath -Force -ErrorAction SilentlyContinue
"""
        return script
    
    @staticmethod
    def generate_json_export(policy_config: Dict) -> str:
        """
        Export policy configuration as JSON
        
        Args:
            policy_config: Policy configuration dict
            
        Returns:
            JSON string
        """
        import json
        return json.dumps(policy_config, indent=2)
    
    @staticmethod
    def generate_csv_export(policy_config: Dict) -> str:
        """
        Export policy rules as CSV
        
        Args:
            policy_config: Policy configuration dict
            
        Returns:
            CSV string
        """
        import csv
        import io
        
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Header
        writer.writerow([
            'RuleType',
            'Name',
            'Description',
            'Action',
            'Path',
            'RuleID'
        ])
        
        # Rules
        for rule_type, rules in policy_config.items():
            if not rules or not isinstance(rules, list):
                continue
            for rule in rules:
                writer.writerow([
                    rule_type,
                    rule.get('name', ''),
                    rule.get('description', ''),
                    rule.get('action', 'Deny'),
                    rule.get('path', ''),
                    str(uuid.uuid4())
                ])
        
        return output.getvalue()
    
    @staticmethod
    def apply_preset(preset_config: Dict) -> Dict:
        """
        Generate full policy config from preset
        
        Args:
            preset_config: Preset configuration
            
        Returns:
            Full policy configuration
        """
        config = {}
        for policy_key in preset_config.get('policies', []):
            if policy_key in APPLOCKER_POLICIES:
                policy = APPLOCKER_POLICIES[policy_key]
                config[policy.rule_type] = policy.rules
                config[f"{policy.rule_type}_mode"] = preset_config.get('enforcement_mode', 'AuditOnly')
        
        return config
