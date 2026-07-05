"""
Graph Integration for ABAC Demo
Extends graph_module.py to work with ABAC dataset
"""
import networkx as nx
from data_loader import ABACDataLoader
from typing import Dict, List


class ABACGraph:
    """
    Graph representation of ABAC access control relationships
    """
    
    def __init__(self, data_dir: str = "data"):
        """Initialize graph from ABAC dataset"""
        self.loader = ABACDataLoader(data_dir)
        self.loader.load_all()
        self.graph = nx.MultiDiGraph()
        self._build_graph()
    
    def _build_graph(self):
        """Build graph from access records"""
        print("Building ABAC graph...")
        
        records = self.loader.get_access_records()
        
        # Add nodes for users, resources, departments, roles
        users = set()
        resources = set()
        departments = set()
        roles = set()
        managers = set()
        
        for _, row in records.iterrows():
            users.add(row['USER_NAME'])
            resources.add(row['RESOURCE_NAME'])
            departments.add(row['DEPARTMENT_NAME'])
            roles.add(row['ROLE_TITLE'])
            managers.add(row['MANAGER_NAME'])
        
        # Add user nodes
        for user in users:
            self.graph.add_node(user, node_type='user')
        
        # Add resource nodes
        for resource in resources:
            self.graph.add_node(resource, node_type='resource')
        
        # Add department nodes
        for dept in departments:
            self.graph.add_node(dept, node_type='department')
        
        # Add role nodes
        for role in roles:
            self.graph.add_node(role, node_type='role')
        
        # Add manager nodes (if not already added as users)
        for manager in managers:
            if manager not in self.graph:
                self.graph.add_node(manager, node_type='manager')
        
        # Add edges from access records
        for _, row in records.iterrows():
            user = row['USER_NAME']
            resource = row['RESOURCE_NAME']
            dept = row['DEPARTMENT_NAME']
            role = row['ROLE_TITLE']
            manager = row['MANAGER_NAME']
            action = 'allowed' if row['ACTION'] == 1 else 'denied'
            
            # User -> Resource (access relationship)
            self.graph.add_edge(user, resource, 
                              relation='accessed', 
                              action=action)
            
            # User -> Department (belongs_to)
            self.graph.add_edge(user, dept, 
                              relation='belongs_to')
            
            # User -> Role (has_role)
            self.graph.add_edge(user, role, 
                              relation='has_role')
            
            # Manager -> User (supervises)
            self.graph.add_edge(manager, user, 
                              relation='supervises')
        
        print(f"  ✓ Graph built: {self.graph.number_of_nodes()} nodes, "
              f"{self.graph.number_of_edges()} edges")
    
    def get_user_context(self, user_name: str) -> Dict:
        """
        Get contextual information about a user from the graph
        
        Args:
            user_name: Name of the user
            
        Returns:
            Dictionary with user context
        """
        if user_name not in self.graph:
            return {'error': 'User not found'}
        
        # Get user's department
        departments = [n for n in self.graph.neighbors(user_name)
                      if self.graph.nodes[n].get('node_type') == 'department']
        
        # Get user's roles
        roles = [n for n in self.graph.neighbors(user_name)
                if self.graph.nodes[n].get('node_type') == 'role']
        
        # Get user's manager
        managers = [n for n, u, d in self.graph.in_edges(user_name, data=True)
                   if d.get('relation') == 'supervises']
        
        # Get resources user has accessed
        accessed_resources = []
        for u, resource, data in self.graph.out_edges(user_name, data=True):
            if data.get('relation') == 'accessed':
                accessed_resources.append({
                    'resource': resource,
                    'action': data.get('action')
                })
        
        return {
            'user': user_name,
            'departments': departments,
            'roles': roles,
            'managers': managers,
            'accessed_resources': accessed_resources[:10],  # Limit to 10
            'total_access_attempts': len(accessed_resources)
        }
    
    def get_resource_access_pattern(self, resource_name: str) -> Dict:
        """
        Get access pattern for a resource
        
        Args:
            resource_name: Name of the resource
            
        Returns:
            Dictionary with access pattern info
        """
        if resource_name not in self.graph:
            return {'error': 'Resource not found'}
        
        # Get users who accessed this resource
        access_attempts = []
        for user, r, data in self.graph.in_edges(resource_name, data=True):
            if data.get('relation') == 'accessed':
                # Get user's role
                user_roles = [n for n in self.graph.neighbors(user)
                            if self.graph.nodes[n].get('node_type') == 'role']
                
                access_attempts.append({
                    'user': user,
                    'action': data.get('action'),
                    'roles': user_roles
                })
        
        # Count allowed vs denied
        allowed = sum(1 for a in access_attempts if a['action'] == 'allowed')
        denied = sum(1 for a in access_attempts if a['action'] == 'denied')
        
        # Most common roles accessing this resource
        role_counts = {}
        for attempt in access_attempts:
            for role in attempt['roles']:
                role_counts[role] = role_counts.get(role, 0) + 1
        
        common_roles = sorted(role_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        
        return {
            'resource': resource_name,
            'total_attempts': len(access_attempts),
            'allowed': allowed,
            'denied': denied,
            'allow_rate': allowed / len(access_attempts) if access_attempts else 0,
            'common_roles': common_roles
        }
    
    def find_similar_users(self, user_name: str, limit: int = 5) -> List[str]:
        """
        Find users similar to the given user (same role and department)
        
        Args:
            user_name: Name of the user
            limit: Maximum number of similar users to return
            
        Returns:
            List of similar user names
        """
        if user_name not in self.graph:
            return []
        
        # Get user's attributes
        user_depts = set(n for n in self.graph.neighbors(user_name)
                        if self.graph.nodes[n].get('node_type') == 'department')
        user_roles = set(n for n in self.graph.neighbors(user_name)
                        if self.graph.nodes[n].get('node_type') == 'role')
        
        # Find users with similar attributes
        similar_users = []
        for node in self.graph.nodes():
            if self.graph.nodes[node].get('node_type') != 'user':
                continue
            if node == user_name:
                continue
            
            # Get this user's attributes
            other_depts = set(n for n in self.graph.neighbors(node)
                            if self.graph.nodes[n].get('node_type') == 'department')
            other_roles = set(n for n in self.graph.neighbors(node)
                            if self.graph.nodes[n].get('node_type') == 'role')
            
            # Calculate similarity (Jaccard)
            dept_sim = len(user_depts & other_depts) / len(user_depts | other_depts) if user_depts or other_depts else 0
            role_sim = len(user_roles & other_roles) / len(user_roles | other_roles) if user_roles or other_roles else 0
            
            similarity = (dept_sim + role_sim) / 2
            
            if similarity > 0:
                similar_users.append((node, similarity))
        
        # Sort by similarity and return top K
        similar_users.sort(key=lambda x: x[1], reverse=True)
        return [user for user, sim in similar_users[:limit]]
    
    def get_graph_stats(self) -> Dict:
        """Get graph statistics"""
        node_types = {}
        for node, data in self.graph.nodes(data=True):
            node_type = data.get('node_type', 'unknown')
            node_types[node_type] = node_types.get(node_type, 0) + 1
        
        return {
            'total_nodes': self.graph.number_of_nodes(),
            'total_edges': self.graph.number_of_edges(),
            'node_types': node_types,
            'is_connected': nx.is_weakly_connected(self.graph)
        }


def retrieve_context_for_request(request: Dict) -> str:
    """
    Retrieve graph context for an access request
    This is the integration point with the existing graph_module
    
    Args:
        request: Access request dictionary
        
    Returns:
        String with contextual information
    """
    graph = ABACGraph("data")
    
    user_name = request['user']['name']
    resource_name = request['resource']['name']
    
    # Get user context
    user_context = graph.get_user_context(user_name)
    
    # Get resource access pattern
    resource_pattern = graph.get_resource_access_pattern(resource_name)
    
    # Find similar users
    similar_users = graph.find_similar_users(user_name, limit=3)
    
    # Format context string
    context = f"""
Access Request Context:

User: {user_name}
- Role: {user_context.get('roles', ['Unknown'])[0] if user_context.get('roles') else 'Unknown'}
- Department: {user_context.get('departments', ['Unknown'])[0] if user_context.get('departments') else 'Unknown'}
- Manager: {user_context.get('managers', ['Unknown'])[0] if user_context.get('managers') else 'Unknown'}
- Previous Access Attempts: {user_context.get('total_access_attempts', 0)}

Resource: {resource_name}
- Total Access Attempts: {resource_pattern.get('total_attempts', 0)}
- Allowed: {resource_pattern.get('allowed', 0)}
- Denied: {resource_pattern.get('denied', 0)}
- Allow Rate: {resource_pattern.get('allow_rate', 0):.1%}

Similar Users: {', '.join(similar_users) if similar_users else 'None found'}
"""
    
    return context.strip()


if __name__ == "__main__":
    print("Testing ABAC Graph Integration\n")
    
    # Build graph
    graph = ABACGraph("data")
    
    # Show stats
    print("\nGraph Statistics:")
    stats = graph.get_graph_stats()
    for key, value in stats.items():
        print(f"  {key}: {value}")
    
    # Test user context
    print("\n" + "="*70)
    print("User Context Example")
    print("="*70)
    
    from data_loader import ABACDataLoader
    loader = ABACDataLoader("data")
    loader.load_all()
    
    request = loader.create_access_request(0)
    user_name = request['user']['name']
    
    context = graph.get_user_context(user_name)
    print(f"\nUser: {context['user']}")
    print(f"Departments: {context['departments']}")
    print(f"Roles: {context['roles']}")
    print(f"Managers: {context['managers']}")
    print(f"Total Access Attempts: {context['total_access_attempts']}")
    
    # Test retrieve context
    print("\n" + "="*70)
    print("Context Retrieval for Access Request")
    print("="*70)
    
    context_str = retrieve_context_for_request(request)
    print(context_str)
