"""
AppLocker Policy Data and Presets - Single Source of Truth
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

@dataclass
class AppLockerPolicy:
    """Represents an AppLocker policy template"""
    name: str
    rule_type: str  # "Exe", "Msi", "Script", "DLL", "Appx"
    description: str
    category: str  # "System Protection", "Application Control", "Script Control", etc.
    enforcement_mode: str  # "Enabled", "AuditOnly"
    default_action: str  # "Allow", "Deny"
    risk_level: str  # "Low", "Medium", "High"
    rules: List[Dict] = field(default_factory=list)
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for JSON serialization"""
        return {
            'name': self.name,
            'rule_type': self.rule_type,
            'description': self.description,
            'category': self.category,
            'enforcement_mode': self.enforcement_mode,
            'default_action': self.default_action,
            'risk_level': self.risk_level,
            'rules': self.rules,
        }

# Predefined policy templates
APPLOCKER_POLICIES = {
    "block_all_except_system": AppLockerPolicy(
        name="Block All Except System",
        rule_type="Exe",
        description="Block all executables except those in System32 and Program Files",
        category="System Protection",
        enforcement_mode="AuditOnly",
        default_action="Deny",
        risk_level="High",
        rules=[
            {
                'name': 'Allow System Directory',
                'path': '%SYSTEM32%',
                'action': 'Allow',
                'condition_type': 'FilePathCondition'
            },
            {
                'name': 'Allow Program Files',
                'path': '%PROGRAMFILES%',
                'action': 'Allow',
                'condition_type': 'FilePathCondition'
            }
        ]
    ),
    "block_scripts_except_system": AppLockerPolicy(
        name="Block Scripts Except System",
        rule_type="Script",
        description="Block script execution except from system directories",
        category="Script Control",
        enforcement_mode="AuditOnly",
        default_action="Deny",
        risk_level="Medium",
        rules=[
            {
                'name': 'Allow System Scripts',
                'path': '%SYSTEM32%\\*',
                'action': 'Allow',
                'condition_type': 'FilePathCondition'
            }
        ]
    ),
    "block_installers_user_writable": AppLockerPolicy(
        name="Block Installers from User-Writable Locations",
        rule_type="Msi",
        description="Prevent MSI installation from user-writable locations",
        category="Installation Control",
        enforcement_mode="AuditOnly",
        default_action="Allow",
        risk_level="Medium",
        rules=[
            {
                'name': 'Block User Temp',
                'path': '%TEMP%\\*',
                'action': 'Deny',
                'condition_type': 'FilePathCondition'
            },
            {
                'name': 'Block Downloads',
                'path': '%USERPROFILE%\\Downloads\\*',
                'action': 'Deny',
                'condition_type': 'FilePathCondition'
            }
        ]
    ),
    "block_dll_except_system": AppLockerPolicy(
        name="Block DLLs Except System",
        rule_type="DLL",
        description="Block DLL loading except from system directories",
        category="System Protection",
        enforcement_mode="AuditOnly",
        default_action="Deny",
        risk_level="High",
        rules=[
            {
                'name': 'Allow System DLLs',
                'path': '%SYSTEM32%\\*',
                'action': 'Allow',
                'condition_type': 'FilePathCondition'
            }
        ]
    ),
    "block_appx_except_windows": AppLockerPolicy(
        name="Block AppX Except Windows Store",
        rule_type="Appx",
        description="Block Windows Store apps except those from Microsoft",
        category="Application Control",
        enforcement_mode="AuditOnly",
        default_action="Allow",
        risk_level="Low",
        rules=[]
    ),
}

# Presets for quick configuration
PRESETS = {
    "Audit Only": {
        "description": "All rules in audit mode - observe without blocking",
        "enforcement_mode": "AuditOnly",
        "policies": list(APPLOCKER_POLICIES.keys()),
        "default_action": "Allow",
    },
    "Conservative": {
        "description": "Allow only from system directories - high security",
        "enforcement_mode": "Enabled",
        "policies": ["block_all_except_system", "block_scripts_except_system"],
        "default_action": "Deny",
    },
    "Balanced": {
        "description": "Block known bad patterns - medium security",
        "enforcement_mode": "Enabled",
        "policies": ["block_installers_user_writable", "block_scripts_except_system"],
        "default_action": "Allow",
    },
    "Permissive": {
        "description": "Minimal blocking - low security, high compatibility",
        "enforcement_mode": "AuditOnly",
        "policies": ["block_installers_user_writable"],
        "default_action": "Allow",
    },
}

# Policy categories for filtering
POLICY_CATEGORIES = [
    "System Protection",
    "Script Control",
    "Installation Control",
    "Application Control",
]

def get_policy_by_type(rule_type: str) -> List[AppLockerPolicy]:
    """Get policies filtered by rule type"""
    return [p for p in APPLOCKER_POLICIES.values() if p.rule_type == rule_type]

def get_policies_by_category(category: str) -> Dict[str, AppLockerPolicy]:
    """Get policies filtered by category"""
    return {k: v for k, v in APPLOCKER_POLICIES.items() if v.category == category}

def get_categories() -> List[str]:
    """Get all unique categories"""
    return sorted(list(set(p.category for p in APPLOCKER_POLICIES.values())))

def get_rule_types() -> List[str]:
    """Get all unique rule types"""
    return sorted(list(set(p.rule_type for p in APPLOCKER_POLICIES.values())))
