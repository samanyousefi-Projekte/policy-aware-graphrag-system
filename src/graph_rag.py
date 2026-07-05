"""
GraphRAG Module with Ollama LLM Integration - FIXED
Compatible with llm_module.py parameter signature
"""
import re
from typing import Dict, List, Union

# Try to import llm_module
try:
    from llm_module import query_ollama, check_ollama_health
    LLM_AVAILABLE = True
except ImportError:
    LLM_AVAILABLE = False


class GraphRAG:
    """GraphRAG with LLM support"""
    
    DATABASES = {
        'engineering_db': {
            'Engineering_Tool_1': 'Development IDE for Python and JavaScript',
            'Engineering_Tool_7': 'Code repository and version control system',
            'Engineering_Tool_14': 'CI/CD pipeline automation tool',
            'Cloud_Storage_1': 'Secure cloud storage for development artifacts',
            'Cloud_Storage_10': 'Backup storage for engineering projects',
            'Monitoring_System_5': 'System health monitoring and alerting'
        },
        'sales_db': {
            'Sales_App_16': 'Customer relationship management system',
            'Sales_App_23': 'Sales pipeline and forecasting tool',
            'CRM_Database_4': 'Customer contact and interaction history',
            'CRM_Database_8': 'Sales performance metrics and analytics'
        },
        'hr_db': {
            'HR_Portal_3': 'Employee self-service portal',
            'HR_Portal_11': 'Benefits and compensation management',
            'Employee_Records': 'Personnel files and employment history'
        },
        'finance_db': {
            'Finanz_Server_2': 'Financial reporting and analysis system',
            'Finanz_Server_15': 'Budget planning and forecasting tools',
            'Accounting_System': 'General ledger and accounts payable/receivable'
        },
        'analytics_db': {
            'Analytics_Dashboard': 'Business intelligence and reporting',
            'Metrics_System': 'KPI tracking and performance metrics',
            'Data_Warehouse': 'Historical data for analysis'
        },
        'intranet_db': {
            'Intranet_Page_17': 'Company news and announcements',
            'Intranet_Page_18': 'Internal documentation and policies',
            'Wiki_System': 'Collaborative knowledge base'
        }
    }
    
    def __init__(self, data_loader):
        self.data_loader = data_loader
        
        if LLM_AVAILABLE:
            self.use_llm = check_ollama_health()
            if self.use_llm:
                print("✓ Ollama LLM available - will generate natural language responses")
            else:
                print("⚠ Ollama not running - using template responses")
        else:
            self.use_llm = False
    
    def query(self, query: str, user_context: Dict, 
              accessible_databases: Union[str, List[str]], mode: str) -> Dict:
        
        if mode == "Baseline" or accessible_databases == "ALL":
            dbs_to_query = list(self.DATABASES.keys())
        else:
            dbs_to_query = accessible_databases if isinstance(accessible_databases, list) else []
        
        results = []
        sources = []
        databases_accessed = []
        
        employee_results = self._search_employee_info(query, user_context)
        if employee_results:
            results.extend(employee_results)
            sources.append("Employee Directory (Public)")
        
        for db_name in dbs_to_query:
            if db_name in self.DATABASES:
                db_results = self._search_database(query, db_name)
                if db_results:
                    results.extend(db_results)
                    sources.append(f"{db_name}")
                    databases_accessed.append(db_name)
        
        if not results:
            content = self._generate_no_results_response(user_context, mode, accessible_databases)
        else:
            if self.use_llm:
                content = self._generate_llm_response(query, results, user_context, mode, dbs_to_query)
            else:
                content = self._generate_template_response(query, results, user_context, mode)
        
        if mode == "OPA":
            content = self._apply_redaction(content, user_context)
        
        return {
            'content': content,
            'sources': sources,
            'databases_accessed': databases_accessed
        }
    
    def _generate_llm_response(self, query: str, results: List[str], 
                              user_context: Dict, mode: str, accessible_databases: List[str]) -> str:
        
        context_data = "\n".join([f"{i+1}. {r}" for i, r in enumerate(results)])
        
        prompt = f"""You are a helpful assistant for a company information system.

User: {user_context.get('name', 'Unknown')} ({user_context.get('role', 'Unknown')})
Department: {user_context.get('department', 'Unknown')}
Access Mode: {mode}

Available Information:
{context_data}

Question: {query}

Answer professionally in 150 words or less based only on the information above."""
        
        try:
            # Call with positional arguments only to avoid keyword argument issues
            llm_response = query_ollama(prompt)
            
            response = f"### 🤖 AI-Generated Response\n\n{llm_response}\n\n---\n"
            response += f"**Access Mode:** {mode}\n"
            response += f"**Databases:** {', '.join(accessible_databases)}\n"
            
            if mode == "OPA":
                response += "\n_✓ Access controlled by policy_"
            else:
                response += "\n_⚠️ Unrestricted access_"
            
            return response
        except Exception as e:
            print(f"⚠ LLM error: {e}, using template")
            return self._generate_template_response(query, results, user_context, mode)
    
    def _generate_template_response(self, query: str, results: List[str], 
                                   user_context: Dict, mode: str) -> str:
        
        response = f"### 📋 Query Response\n\n"
        response += f"**User:** {user_context.get('name', 'Unknown')}\n"
        response += f"**Role:** {user_context.get('role', 'Unknown')}\n"
        response += f"**Access Mode:** {mode}\n\n---\n\n"
        response += f"**Results for:** {query}\n\n"
        
        for i, result in enumerate(results, 1):
            response += f"{i}. {result}\n\n"
        
        if mode == "OPA":
            response += "\n_✓ Access controlled by policy_"
        else:
            response += "\n_⚠️ Unrestricted access_"
        
        return response
    
    def _search_employee_info(self, query: str, user_context: Dict) -> List[str]:
        query_lower = query.lower()
        results = []
        
        keywords = ['employee', 'staff', 'person', 'people', 'who', 'team']
        
        if any(k in query_lower for k in keywords):
            results.append(f"**Employee Info:** Role: {user_context.get('role', 'N/A')}, "
                          f"Department: {user_context.get('department', 'N/A')}")
        
        return results
    
    def _search_database(self, query: str, db_name: str) -> List[str]:
        query_lower = query.lower()
        results = []
        
        for resource_name, description in self.DATABASES.get(db_name, {}).items():
            query_words = query_lower.split()
            matches = sum(1 for word in query_words 
                         if len(word) > 3 and (word in resource_name.lower() or word in description.lower()))
            
            if matches > 0:
                results.append(f"**{resource_name}** ({db_name}): {description}")
        
        return results
    
    def _generate_no_results_response(self, user_context: Dict, mode: str, 
                                     accessible_databases: Union[str, List[str]]) -> str:
        
        response = f"### No Results Found\n\n"
        response += f"**User:** {user_context.get('name', 'Unknown')}\n"
        response += f"**Role:** {user_context.get('role', 'Unknown')}\n"
        response += f"**Mode:** {mode}\n\n"
        
        if mode == "OPA":
            if isinstance(accessible_databases, list) and accessible_databases:
                response += f"Accessible DBs: {', '.join(accessible_databases)}\n\n"
                response += "No information found in your permitted databases.\n"
            else:
                response += "No database access for this query.\n"
        else:
            response += "No matching information found.\n"
        
        return response
    
    def _apply_redaction(self, content: str, user_context: Dict) -> str:
        role = user_context.get('role', '')
        
        if 'HR' not in role and 'Manager' not in role:
            content = re.sub(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
                           '[REDACTED_EMAIL]', content)
        
        content = re.sub(r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b', '[REDACTED_PHONE]', content)
        
        if 'Data_Scientist' not in role and 'Finanz' not in user_context.get('department', ''):
            content = re.sub(r'[\$€][\d,]+\.?\d*', '[REDACTED_AMOUNT]', content)
        
        content = re.sub(r'\b\d{3}-\d{2}-\d{4}\b', '[REDACTED_ID]', content)
        
        return content


if __name__ == "__main__":
    from data_loader import ABACDataLoader
    
    print("Testing GraphRAG with LLM\n")
    
    loader = ABACDataLoader("data")
    loader.load_all()
    
    graph_rag = GraphRAG(loader)
    
    test = {
        'user': {
            'name': 'John Doe',
            'role': 'IT_Support',
            'department': 'IT-Abteilung',
            'manager': 'Jane Manager',
            'role_family': 'Technical'
        },
        'query': 'What engineering tools are available?',
        'accessible_dbs': ['engineering_db', 'analytics_db']
    }
    
    print("="*80)
    print(f"User: {test['user']['name']} ({test['user']['role']})")
    print(f"Query: {test['query']}")
    print("-"*80)
    
    try:
        result = graph_rag.query(test['query'], test['user'], test['accessible_dbs'], 'OPA')
        print(result['content'])
        print(f"\nDBs: {result['databases_accessed']}")
    except Exception as e:
        print(f"Error: {e}")
    
    print("="*80)