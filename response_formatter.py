#!/usr/bin/env python3
"""
RESPONSE FORMATTER MODULE
Converts JSON responses to XML, CSV, and YAML formats
"""

from typing import Dict, Any
import json
import csv
from io import StringIO

class ResponseFormatter:
    """Convert API responses to multiple formats"""
    
    def to_xml(self, data: Dict[str, Any], root_tag: str = 'response') -> str:
        """Convert dict to XML"""
        def dict_to_xml(d, tag='item'):
            xml = f'<{tag}>'
            for key, value in d.items():
                if isinstance(value, dict):
                    xml += dict_to_xml(value, key)
                elif isinstance(value, list):
                    xml += f'<{key}>'
                    for item in value:
                        if isinstance(item, dict):
                            xml += dict_to_xml(item, 'item')
                        else:
                            xml += f'<item>{self._escape_xml(str(item))}</item>'
                    xml += f'</{key}>'
                else:
                    xml += f'<{key}>{self._escape_xml(str(value))}</{key}>'
            xml += f'</{tag}>'
            return xml
        
        return f'<?xml version="1.0" encoding="UTF-8"?>\n{dict_to_xml(data, root_tag)}'
    
    def to_csv(self, data: Dict[str, Any]) -> str:
        """Convert dict to CSV (flattened)"""
        output = StringIO()
        
        # Flatten nested dictionaries
        flat_data = self._flatten_dict(data)
        
        writer = csv.writer(output)
        # Write header
        writer.writerow(flat_data.keys())
        # Write values
        writer.writerow(flat_data.values())
        
        return output.getvalue()
    
    def to_yaml(self, data: Dict[str, Any]) -> str:
        """Convert dict to YAML"""
        def dict_to_yaml(d, indent=0):
            yaml = ''
            for key, value in d.items():
                if isinstance(value, dict):
                    yaml += f"{'  ' * indent}{key}:\n{dict_to_yaml(value, indent + 1)}"
                elif isinstance(value, list):
                    yaml += f"{'  ' * indent}{key}:\n"
                    for item in value:
                        if isinstance(item, dict):
                            yaml += f"{'  ' * (indent + 1)}-\n{dict_to_yaml(item, indent + 2)}"
                        else:
                            yaml += f"{'  ' * (indent + 1)}- {item}\n"
                else:
                    yaml += f"{'  ' * indent}{key}: {value}\n"
            return yaml
        
        return dict_to_yaml(data)
    
    def _flatten_dict(self, d: Dict[str, Any], parent_key: str = '', sep: str = '_') -> Dict[str, Any]:
        """Flatten nested dictionary"""
        items = []
        for k, v in d.items():
            new_key = f"{parent_key}{sep}{k}" if parent_key else k
            if isinstance(v, dict):
                items.extend(self._flatten_dict(v, new_key, sep=sep).items())
            elif isinstance(v, list):
                # Convert lists to comma-separated strings
                items.append((new_key, ', '.join(str(x) for x in v)))
            else:
                items.append((new_key, v))
        return dict(items)
    
    def _escape_xml(self, text: str) -> str:
        """Escape XML special characters"""
        return (text
                .replace('&', '&amp;')
                .replace('<', '&lt;')
                .replace('>', '&gt;')
                .replace('"', '&quot;')
                .replace("'", '&apos;'))

# Global instance
response_formatter = ResponseFormatter()
