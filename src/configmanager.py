"""
AppLocker Configuration Manager - Save/Load Policies
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

class PolicyConfigManager:
    """Manage saving and loading AppLocker policy configurations"""
    
    CONFIG_DIR = Path(".applocker_configs")
    
    @classmethod
    def ensure_config_dir(cls) -> None:
        """Ensure config directory exists"""
        cls.CONFIG_DIR.mkdir(exist_ok=True)
    
    @classmethod
    def save_policy(
        cls,
        policy_config: Dict,
        name: str,
        description: str = "",
        policy_type: str = "custom"
    ) -> str:
        """
        Save a policy configuration to disk
        
        Args:
            policy_config: Policy configuration dict
            name: Friendly name for the policy
            description: Optional description
            policy_type: "baseline", "custom", "preset", etc.
            
        Returns:
            Path to saved file
        """
        cls.ensure_config_dir()
        
        # Sanitize filename
        safe_name = "".join(c for c in name if c.isalnum() or c in (' ', '_', '-')).strip()
        filename = f"{safe_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        filepath = cls.CONFIG_DIR / filename
        
        config_data = {
            "name": name,
            "description": description,
            "policy_type": policy_type,
            "created": datetime.now().isoformat(),
            "config": policy_config
        }
        
        with open(filepath, 'w') as f:
            json.dump(config_data, f, indent=2)
        
        return str(filepath)
    
    @classmethod
    def load_policy(cls, filepath: str) -> Optional[Dict]:
        """
        Load a policy configuration from disk
        
        Args:
            filepath: Path to policy file
            
        Returns:
            Policy configuration dict or None if not found
        """
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)
            return data.get("config")
        except (FileNotFoundError, json.JSONDecodeError):
            return None
    
    @classmethod
    def list_policies(cls) -> List[Dict]:
        """
        List all saved policy configurations
        
        Returns:
            List of policy metadata (name, description, path, created)
        """
        cls.ensure_config_dir()
        
        policies = []
        for filepath in sorted(cls.CONFIG_DIR.glob("*.json"), reverse=True):
            try:
                with open(filepath, 'r') as f:
                    data = json.load(f)
                policies.append({
                    "name": data.get("name", filepath.stem),
                    "description": data.get("description", ""),
                    "policy_type": data.get("policy_type", "custom"),
                    "created": data.get("created", "Unknown"),
                    "path": str(filepath),
                    "filename": filepath.name
                })
            except json.JSONDecodeError:
                continue
        
        return policies
    
    @classmethod
    def delete_policy(cls, filepath: str) -> bool:
        """
        Delete a saved policy configuration
        
        Args:
            filepath: Path to policy file
            
        Returns:
            True if deleted, False if not found
        """
        try:
            Path(filepath).unlink()
            return True
        except FileNotFoundError:
            return False
    
    @classmethod
    def export_as_json(cls, policy_config: Dict) -> str:
        """
        Export policy configuration as JSON string
        
        Args:
            policy_config: Policy configuration dict
            
        Returns:
            JSON string
        """
        return json.dumps(policy_config, indent=2)
    
    @classmethod
    def import_from_json(cls, json_str: str) -> Optional[Dict]:
        """
        Import policy configuration from JSON string
        
        Args:
            json_str: JSON string to import
            
        Returns:
            Policy configuration dict or None if invalid
        """
        try:
            return json.loads(json_str)
        except json.JSONDecodeError:
            return None
    
    @classmethod
    def export_as_xml(cls, policy_config: Dict) -> str:
        """
        Export policy configuration as XML
        
        Args:
            policy_config: Policy configuration dict
            
        Returns:
            XML string
        """
        from src.applocker_generator import AppLockerGenerator
        return AppLockerGenerator.generate_xml(policy_config)
    
    @classmethod
    def export_as_powershell(cls, policy_config: Dict, gpo_name: str = "AppLocker Policy") -> str:
        """
        Export policy configuration as PowerShell script
        
        Args:
            policy_config: Policy configuration dict
            gpo_name: Name for the GPO
            
        Returns:
            PowerShell script string
        """
        from src.applocker_generator import AppLockerGenerator
        xml = AppLockerGenerator.generate_xml(policy_config)
        return AppLockerGenerator.generate_gpo_powershell(xml, gpo_name)
