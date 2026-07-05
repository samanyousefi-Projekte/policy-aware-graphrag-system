"""
Access Controller - Simplified
Handles Baseline vs OPA access decisions with clear database mapping
FIXED: Corrected OPA URL endpoint
"""
import requests
import time
from typing import Dict, List

# OPA Configuration - FIXED: Added /decision endpoint
OPA_URL = "http://localhost:8181/v1/data/access/control/decision"

# Database to Resource Type Mapping
DATABASE_MAPPING = {
    'engineering_db': ['Engineering_Tool', 'Cloud_Storage', 'Monitoring_System'],
    'sales_db': ['Sales_App', 'CRM_Database'],
    'hr_db': ['HR_Portal'],
    'finance_db': ['Finanz_Server'],
    'intranet_db': ['Intranet_Page'],
    'analytics_db': ['CRM_Database', 'Monitoring_System']
}

# Role to Database Access Mapping (derived from access_records.csv patterns)
ROLE_DATABASE_ACCESS = {
    'IT_Support': ['engineering_db', 'analytics_db', 'intranet_db'],
    'Software_Engineer': ['engineering_db', 'intranet_db'],
    'System_Admin': ['engineering_db', 'analytics_db', 'intranet_db'],
    'Vertriebsleiter': ['sales_db', 'intranet_db'],
    'Data_Scientist': ['sales_db', 'finance_db', 'analytics_db', 'intranet_db'],
    'Analyst': ['analytics_db', 'intranet_db'],
    'Manager': ['hr_db', 'sales_db', 'intranet_db'],
    'Projektleiter': ['engineering_db', 'sales_db', 'analytics_db', 'intranet_db']
}

# Department to Database Access Mapping
DEPARTMENT_DATABASE_ACCESS = {
    'IT-Abteilung': ['engineering_db', 'analytics_db'],
    'Vertrieb': ['sales_db'],
    'Forschung': ['finance_db', 'analytics_db'],
    'Personalwesen': ['hr_db'],
    'Finanz-Team': ['finance_db', 'sales_db'],
    'Marketing-Gruppe': ['sales_db', 'analytics_db'],
    'Produktion': ['analytics_db']
}


class AccessController:
    """
    Controls access based on user role and department
    Maps users to databases they can access
    """
    
    def __init__(self, data_loader):
        """Initialize with data loader"""
        self.data_loader = data_loader
        self.opa_available = self._check_opa()
    
    def _check_opa(self) -> bool:
        """Check if OPA server is available"""
        try:
            response = requests.get("http://localhost:8181/health", timeout=2)
            return response.status_code == 200
        except:
            return False
    
    def get_user_permissions(self, role: str, department: str) -> Dict:
        """
        Get user's permissions based on role and department
        Returns which databases and resource types they can access
        """
        # Get databases from role
        role_dbs = ROLE_DATABASE_ACCESS.get(role, [])
        
        # Get databases from department
        dept_dbs = DEPARTMENT_DATABASE_ACCESS.get(department, [])
        
        # Combine (union) - user gets access from both role AND department
        allowed_dbs = list(set(role_dbs + dept_dbs))
        
        # Map databases to resource types
        allowed_resources = []
        for db in allowed_dbs:
            allowed_resources.extend(DATABASE_MAPPING.get(db, []))
        
        allowed_resources = list(set(allowed_resources))
        
        # All databases not in allowed list are denied
        all_dbs = list(DATABASE_MAPPING.keys())
        denied_dbs = [db for db in all_dbs if db not in allowed_dbs]
        
        # Map denied databases to resource types
        denied_resources = []
        for db in denied_dbs:
            denied_resources.extend(DATABASE_MAPPING.get(db, []))
        
        denied_resources = list(set(denied_resources))
        
        return {
            'allowed_databases': allowed_dbs,
            'denied_databases': denied_dbs,
            'allowed_resources': allowed_resources,
            'denied_resources': denied_resources
        }
    
    def check_access(self, user_context: Dict, query: str) -> Dict:
        """
        Check if user has access based on their role and department
        
        Args:
            user_context: Dict with 'role' and 'department'
            query: User's query text
            
        Returns:
            Dict with decision details
        """
        role = user_context.get('role', '')
        department = user_context.get('department', '')
        
        # Get user permissions
        permissions = self.get_user_permissions(role, department)
        
        # Analyze query to determine which databases are needed
        requested_dbs = self._analyze_query_databases(query)
        
        # Check if user has access to all requested databases
        accessible = []
        restricted = []
        
        for db in requested_dbs:
            if db in permissions['allowed_databases']:
                accessible.append(db)
            else:
                restricted.append(db)
        
        # If no specific databases detected in query, allow access to permitted ones
        if not requested_dbs:
            accessible = permissions['allowed_databases']
            restricted = []
        
        # Decision: allow if no restricted databases, or if user is accessing allowed databases
        allowed = len(restricted) == 0 or len(accessible) > 0
        
        # Try OPA if available for additional policy check
        opa_decision = None
        matched_rules = []
        
        if self.opa_available:
            opa_result = self._query_opa(user_context, query)
            if opa_result:
                opa_decision = opa_result.get('decision', 'allow')
                matched_rules = opa_result.get('matched_rules', [])
                
                # OPA can override: if OPA says deny, we deny
                if opa_decision == 'deny':
                    allowed = False
        
        # Build reason
        if allowed:
            if accessible:
                reason = f"Role '{role}' and Department '{department}' have access to: {', '.join(accessible)}"
            else:
                reason = f"Role '{role}' has general access permissions"
        else:
            if restricted:
                reason = f"Access denied - Role '{role}' does not have permission for: {', '.join(restricted)}"
            else:
                reason = f"Access denied by policy"
        
        return {
            'allowed': allowed,
            'action': 'allow' if allowed else 'deny',
            'reason': reason,
            'accessible_databases': accessible if accessible else permissions['allowed_databases'],
            'restricted_databases': restricted,
            'matched_rules': matched_rules,
            'opa_decision': opa_decision
        }
    
    def _analyze_query_databases(self, query: str) -> List[str]:
        """
        Analyze query to determine which databases are being requested
        Simple keyword matching
        """
        query_lower = query.lower()
        requested = []
        
        # Check for database-related keywords
        db_keywords = {
            'engineering_db': ['engineering', 'tool', 'development', 'cloud storage', 'monitoring'],
            'sales_db': ['sales', 'customer', 'crm', 'revenue'],
            'hr_db': ['employee', 'hr', 'personnel', 'human resources', 'staff'],
            'finance_db': ['finance', 'financial', 'budget', 'accounting'],
            'analytics_db': ['analytics', 'metrics', 'statistics', 'analysis'],
            'intranet_db': ['intranet', 'internal', 'portal']
        }
        
        for db, keywords in db_keywords.items():
            for keyword in keywords:
                if keyword in query_lower:
                    requested.append(db)
                    break
        
        return list(set(requested))
    
    def _query_opa(self, user_context: Dict, query: str) -> Dict:
        """Query OPA for policy decision"""
        try:
            # Extract resource name from query
            resource_name = self._extract_resource_from_query(query)
            
            payload = {
                "input": {
                    "user": {
                        "role_title": user_context.get('role', ''),
                        "department_name": user_context.get('department', ''),
                        "name": user_context.get('name', ''),
                        "role_family_name": user_context.get('role_family', 'Unknown')
                    },
                    "resource": {
                        "name": resource_name
                    }
                }
            }
            
            response = requests.post(
                OPA_URL,
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()
                result = data.get("result", {})
                
                # Handle both formats
                if isinstance(result, dict):
                    decision = result.get('decision', 'deny')
                    metadata = result.get('metadata', {})
                    matched_rules = list(metadata.get('matched_rules', []))
                else:
                    decision = result if result in ['allow', 'deny', 'redact'] else 'deny'
                    matched_rules = []
                
                return {
                    'decision': decision,
                    'matched_rules': matched_rules
                }
        except Exception as e:
            print(f"OPA query failed: {e}")
        
        return None
    
    def _extract_resource_from_query(self, query: str) -> str:
        """
        Extract resource name from query
        Simple keyword matching
        """
        query_lower = query.lower()
        
        # Check for resource type keywords
        resource_keywords = {
            'Engineering_Tool': ['engineering tool', 'development tool', 'engineering'],
            'Cloud_Storage': ['cloud storage', 'cloud', 'storage'],
            'Monitoring_System': ['monitoring', 'metrics', 'monitoring system'],
            'Sales_App': ['sales app', 'sales application'],
            'CRM_Database': ['crm', 'customer', 'crm database'],
            'HR_Portal': ['hr', 'hr portal', 'employee', 'personnel'],
            'Finanz_Server': ['finance', 'financial', 'finanz'],
            'Intranet_Page': ['intranet', 'internal page']
        }
        
        for resource, keywords in resource_keywords.items():
            for keyword in keywords:
                if keyword in query_lower:
                    return resource
        
        # Default: generic resource name
        return 'Unknown_Resource'


if __name__ == "__main__":
    # Test the access controller
    from data_loader import ABACDataLoader
    
    loader = ABACDataLoader("data")
    loader.load_all()
    
    controller = AccessController(loader)
    
    # Test cases
    test_users = [
        {'role': 'IT_Support', 'department': 'IT-Abteilung', 'name': 'Test User 1'},
        {'role': 'Vertriebsleiter', 'department': 'Vertrieb', 'name': 'Test User 2'},
        {'role': 'Analyst', 'department': 'IT-Abteilung', 'name': 'Jonas Schmidt'},
    ]
    
    test_queries = [
        "Show me all engineering tools",
        "Access sales data and customer information",
        "Display employee HR records",
        "show Cloud_Storage"
    ]
    
    print("Testing Access Controller (FIXED VERSION)\n")
    print("="*80)
    
    for user in test_users:
        print(f"\nUser: {user['name']}")
        print(f"Role: {user['role']}, Department: {user['department']}")
        
        permissions = controller.get_user_permissions(user['role'], user['department'])
        print(f"Allowed DBs: {permissions['allowed_databases']}")
        print(f"Allowed Resources: {permissions['allowed_resources']}")
        
        for query in test_queries:
            print(f"\n  Query: '{query}'")
            decision = controller.check_access(user, query)
            print(f"  Decision: {decision['action'].upper()}")
            print(f"  Reason: {decision['reason']}")
            if decision['matched_rules']:
                print(f"  Matched Rules: {decision['matched_rules']}")
            if decision['accessible_databases']:
                print(f"  Accessible: {decision['accessible_databases']}")
            if decision['restricted_databases']:
                print(f"  Restricted: {decision['restricted_databases']}")
        
        print("\n" + "-"*80)