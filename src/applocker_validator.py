"""
AppLocker Policy Validation
Validates XML, detects issues, provides recommendations
"""

import xml.etree.ElementTree as ET
from typing import Dict, List, Tuple

class AppLockerValidator:
    """Validate AppLocker policies and detect issues"""
    
    @staticmethod
    def validate_xml(xml_string: str) -> Tuple[bool, List[str]]:
        """
        Validate AppLocker XML policy
        
        Args:
            xml_string: XML policy string
            
        Returns:
            Tuple of (is_valid, list_of_errors)
        """
        errors = []
        
        try:
            root = ET.fromstring(xml_string)
        except ET.ParseError as e:
            errors.append(f"XML Parse Error: {str(e)}")
            return False, errors
        
        # Check root element
        if root.tag != "AppLockerPolicy":
            errors.append("Root element must be 'AppLockerPolicy'")
        
        # Check version attribute
        if 'Version' not in root.attrib:
            errors.append("Missing 'Version' attribute on AppLockerPolicy element")
        
        # Check rule collections
        for rule_collection in root.findall('RuleCollection'):
            rule_type = rule_collection.get('Type')
            enforcement_mode = rule_collection.get('EnforcementMode')
            
            if not rule_type:
                errors.append("RuleCollection missing 'Type' attribute")
            elif rule_type not in ['Exe', 'Msi', 'Script', 'DLL', 'Appx']:
                errors.append(f"Invalid RuleCollection Type: {rule_type}")
            
            if not enforcement_mode:
                errors.append("RuleCollection missing 'EnforcementMode' attribute")
            elif enforcement_mode not in ['Enabled', 'AuditOnly', 'NotConfigured']:
                errors.append(f"Invalid EnforcementMode: {enforcement_mode}")
            
            # Validate rules
            for rule in rule_collection.findall('FilePathRule'):
                if 'Id' not in rule.attrib:
                    errors.append("FilePathRule missing 'Id' attribute")
                if 'Name' not in rule.attrib:
                    errors.append("FilePathRule missing 'Name' attribute")
                if 'Action' not in rule.attrib:
                    errors.append("FilePathRule missing 'Action' attribute")
        
        return len(errors) == 0, errors
    
    @staticmethod
    def audit_policy(policy_config: Dict) -> Dict:
        """
        Audit AppLocker policy for security issues
        
        Args:
            policy_config: Policy configuration
            
        Returns:
            Dict with audit findings
        """
        audit = {
            'warnings': [],
            'recommendations': [],
            'issues': [],
            'security_score': 100
        }
        
        # Check if all rule types are in audit mode
        audit_only_modes = all(
            policy_config.get(f"{rt}_mode", "AuditOnly") == "AuditOnly"
            for rt in ['Exe', 'Msi', 'Script', 'DLL', 'Appx']
            if f"{rt}_mode" in policy_config
        )
        
        if audit_only_modes:
            audit['warnings'].append("All rules are in Audit mode - policies not enforcing")
            audit['security_score'] -= 20
        
        # Check for overly permissive rules
        for rule_type, rules in policy_config.items():
            if not isinstance(rules, list):
                continue
            
            for rule in rules:
                if rule.get('path') == '*' and rule.get('action') == 'Allow':
                    audit['issues'].append(f"Overly permissive rule: {rule.get('name', 'Unknown')}")
                    audit['security_score'] -= 15
        
        # Recommendations based on configuration
        if not policy_config.get('Exe'):
            audit['recommendations'].append("Consider adding EXE rules to prevent unauthorized executables")
        
        if not policy_config.get('Script'):
            audit['recommendations'].append("Consider adding Script rules to prevent script-based attacks")
        
        if not policy_config.get('Msi'):
            audit['recommendations'].append("Consider adding MSI rules to control installations")
        
        # Ensure security score is 0-100
        audit['security_score'] = max(0, min(100, audit['security_score']))
        
        return audit
    
    @staticmethod
    def detect_conflicts(policy_config: Dict) -> List[Dict]:
        """
        Detect conflicting rules in policy
        
        Args:
            policy_config: Policy configuration
            
        Returns:
            List of detected conflicts
        """
        conflicts = []
        
        # Check for conflicting Allow/Deny rules
        for rule_type, rules in policy_config.items():
            if not isinstance(rules, list):
                continue
            
            allow_paths = set()
            deny_paths = set()
            
            for rule in rules:
                path = rule.get('path', '')
                action = rule.get('action', 'Deny')
                
                if action == 'Allow':
                    allow_paths.add(path)
                elif action == 'Deny':
                    deny_paths.add(path)
            
            # Find overlapping paths
            overlaps = allow_paths & deny_paths
            if overlaps:
                for path in overlaps:
                    conflicts.append({
                        'severity': 'HIGH',
                        'type': 'Path Conflict',
                        'description': f'Both Allow and Deny rules for path: {path}',
                        'rule_type': rule_type
                    })
        
        return conflicts
    
    @staticmethod
    def check_common_issues(xml_string: str) -> List[Dict]:
        """
        Check for common AppLocker configuration issues
        
        Args:
            xml_string: XML policy string
            
        Returns:
            List of issues found
        """
        issues = []
        
        try:
            root = ET.fromstring(xml_string)
        except:
            return [{'severity': 'CRITICAL', 'issue': 'Invalid XML'}]
        
        # Check for missing Rule Collections
        rule_types = set(rc.get('Type') for rc in root.findall('RuleCollection'))
        recommended = {'Exe', 'Msi', 'Script'}
        
        missing = recommended - rule_types
        if missing:
            issues.append({
                'severity': 'MEDIUM',
                'issue': f'Missing rule collections: {", ".join(missing)}',
                'recommendation': f'Add rules for: {", ".join(missing)}'
            })
        
        # Check for rules with wildcard paths
        for rule_collection in root.findall('.//FilePathRule'):
            path = rule_collection.find('Conditions/FilePathCondition')
            if path is not None and path.get('Path') == '*':
                issues.append({
                    'severity': 'HIGH',
                    'issue': f'Wildcard rule: {rule_collection.get("Name")}',
                    'recommendation': 'Narrow down the path scope'
                })
        
        return issues
