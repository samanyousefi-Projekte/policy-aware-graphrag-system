"""
Updated OPA Handler for ABAC Access Control
Handles policy decisions for attribute-based access requests
FIXED: Corrected OPA URL endpoint
"""
import requests
import json
import time
from typing import Dict
from datetime import datetime

# OPA server configuration - FIXED: Added /decision endpoint
OPA_URL = "http://localhost:8181/v1/data/access/control/decision"


def opa_decision(request: Dict) -> Dict:
    """
    Send access request to OPA for policy evaluation
    
    Args:
        request: Access request with user and resource attributes
        
    Returns:
        Dictionary with action ('allow' or 'deny'), metadata, and latency
    """
    start_time = time.time()
    
    # Prepare input for OPA
    payload = {
        "input": {
            "user": request['user'],
            "resource": request['resource']
        }
    }
    
    try:
        # Send POST request to OPA
        response = requests.post(
            OPA_URL,
            json=payload,
            headers={"Content-Type": "application/json"},
            timeout=5
        )
        
        latency_ms = (time.time() - start_time) * 1000
        
        if response.status_code == 200:
            data = response.json()
            
            # Extract decision from OPA result
            # Handle both formats: {"result": "allow"} or {"result": {"decision": "allow"}}
            result = data.get("result")
            
            if isinstance(result, dict):
                # Format: {"result": {"decision": "allow", "metadata": {...}}}
                decision = result.get("decision", "deny")
                metadata = result.get("metadata", {})
            else:
                # Format: {"result": "allow"}
                decision = result if result in ['allow', 'deny', 'redact'] else 'deny'
                metadata = {}
            
            return {
                'action': decision,
                'metadata': metadata,
                'latency_ms': round(latency_ms, 3),
                'mode': 'opa',
                'success': True
            }
        else:
            # OPA error - fail closed (deny)
            print(f"OPA returned status {response.status_code}: {response.text}")
            return {
                'action': 'deny',
                'metadata': {
                    'error': f'OPA returned status {response.status_code}'
                },
                'latency_ms': round(latency_ms, 3),
                'mode': 'opa',
                'success': False
            }
    
    except requests.exceptions.ConnectionError:
        latency_ms = (time.time() - start_time) * 1000
        print("Warning: Could not connect to OPA server. Failing closed (deny).")
        return {
            'action': 'deny',
            'metadata': {
                'error': 'OPA server not reachable'
            },
            'latency_ms': round(latency_ms, 3),
            'mode': 'opa',
            'success': False
        }
    
    except Exception as e:
        latency_ms = (time.time() - start_time) * 1000
        print(f"Error in OPA decision: {e}")
        return {
            'action': 'deny',
            'metadata': {
                'error': str(e)
            },
            'latency_ms': round(latency_ms, 3),
            'mode': 'opa',
            'success': False
        }


def batch_opa_decision(requests: list) -> list:
    """
    Make OPA decisions for a batch of requests
    
    Args:
        requests: List of access request dictionaries
        
    Returns:
        List of decision dictionaries
    """
    return [opa_decision(req) for req in requests]


def check_opa_health() -> bool:
    """Check if OPA server is running"""
    try:
        response = requests.get("http://localhost:8181/health", timeout=2)
        return response.status_code == 200
    except:
        return False


if __name__ == "__main__":
    print("Testing ABAC OPA Handler (FIXED VERSION)\n")
    print("=" * 70)
    
    # Check OPA health
    if check_opa_health():
        print("✓ OPA server is running\n")
    else:
        print("✗ OPA server is not available\n")
        print("Start OPA with: opa run --server --addr :8181 policy.rego\n")
        exit(1)
    
    # Test with sample request
    try:
        from data_loader import ABACDataLoader
        
        loader = ABACDataLoader("data")
        loader.load_all()
        
        # Get first access request
        request = loader.create_access_request(0)
        
        print("Test Access Request:")
        print(f"  User: {request['user']['name']}")
        print(f"  Role: {request['user']['role_title']}")
        print(f"  Department: {request['user']['department_name']}")
        print(f"  Resource: {request['resource']['name']}")
        print(f"  Ground Truth: {request['ground_truth']['action']}")
        print()
        
        # Make OPA decision
        print("Sending request to OPA...")
        print(f"  URL: {OPA_URL}")
        print(f"  Payload: {json.dumps({'input': {'user': request['user'], 'resource': request['resource']}}, indent=2)}")
        print()
        
        decision = opa_decision(request)
        
        print("OPA Decision:")
        print(f"  Action: {decision['action']}")
        print(f"  Latency: {decision['latency_ms']}ms")
        print(f"  Success: {decision['success']}")
        if 'matched_rules' in decision.get('metadata', {}):
            print(f"  Matched Rules: {decision['metadata']['matched_rules']}")
        
        # Compare with ground truth
        print()
        if decision['action'] == request['ground_truth']['action']:
            print("✓ Decision matches ground truth!")
        else:
            print(f"✗ Decision mismatch: OPA={decision['action']}, Ground Truth={request['ground_truth']['action']}")
        
    except ImportError:
        print("Note: data_loader module not found. Testing with manual request...")
        
        # Manual test request
        test_request = {
            'user': {
                'name': 'Jonas Schmidt',
                'role_title': 'Analyst',
                'department_name': 'IT-Abteilung',
                'role_family_name': 'Technisches_Team'
            },
            'resource': {
                'name': 'Cloud_Storage',
                'resource_id': 12345
            }
        }
        
        print("Test Access Request:")
        print(f"  User: {test_request['user']['name']}")
        print(f"  Role: {test_request['user']['role_title']}")
        print(f"  Department: {test_request['user']['department_name']}")
        print(f"  Resource: {test_request['resource']['name']}")
        print()
        
        decision = opa_decision(test_request)
        
        print("OPA Decision:")
        print(f"  Action: {decision['action']}")
        print(f"  Latency: {decision['latency_ms']}ms")
        print(f"  Success: {decision['success']}")
        if decision.get('metadata'):
            print(f"  Metadata: {decision['metadata']}")
        
        print()
        if decision['action'] == 'allow':
            print("✓ Analyst in IT-Abteilung CAN access Cloud_Storage (as expected)")
        else:
            print("✗ ERROR: Analyst in IT-Abteilung SHOULD be able to access Cloud_Storage!")
            print("  Check your policy.rego file for the rule:")
            print("    allow_rules contains \"analyst_it_cloud\" if {")
            print("        input.user.role_title == \"Analyst\"")
            print("        input.user.department_name == \"IT-Abteilung\"")
            print("        startswith(input.resource.name, \"Cloud_Storage\")")
            print("    }")
    
    print()
    print("=" * 70)