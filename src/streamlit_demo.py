"""
GraphRAG Security with OPA - Simplified Demo
Clear demonstration of Baseline vs OPA access control
FIXED: Added fallbacks for missing modules
"""
import streamlit as st
import pandas as pd
import time
import json
from datetime import datetime
from pathlib import Path

# Page configuration
st.set_page_config(
    page_title="GraphRAG Security Demo",
    page_icon="",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Import modules with fallbacks
from data_loader import ABACDataLoader
from access_controller import AccessController

# Try to import GraphRAG, use fallback if not available
try:
    from graph_rag import GraphRAG
except ImportError:
    try:
        from graph_abac import ABACGraph as GraphRAG
    except ImportError:
        # Fallback: Simple mock GraphRAG
        class GraphRAG:
            def __init__(self, loader):
                self.loader = loader
            
            def query(self, query, user_context, accessible_databases, mode):
                """Mock query method"""
                if isinstance(accessible_databases, list):
                    dbs_str = ', '.join(accessible_databases)
                else:
                    dbs_str = str(accessible_databases)
                
                return {
                    'content': f"**Query Result (Mock)**\n\nProcessed query: '{query}'\n\nUser: {user_context.get('name', 'Unknown')}\nRole: {user_context.get('role', 'Unknown')}\n\nAccessible Databases: {dbs_str}\n\nMode: {mode}",
                    'sources': ['Mock Database'],
                    'databases_accessed': accessible_databases if isinstance(accessible_databases, list) else [accessible_databases]
                }

# Try to import SystemLogger, use fallback if not available
try:
    from logger import SystemLogger
except ImportError:
    # Fallback: Simple logger
    class SystemLogger:
        def __init__(self):
            self.logs = []
        
        def log(self, entry):
            self.logs.append(entry)
        
        def get_logs(self):
            return self.logs

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        text-align: center;
        padding: 1.5rem;
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        border-radius: 10px;
        margin-bottom: 1rem;
    }
    .mode-baseline {
        background-color: #fff3cd;
        border-left: 4px solid #ffc107;
        padding: 1rem;
        border-radius: 5px;
    }
    .mode-opa {
        background-color: #d4edda;
        border-left: 4px solid #28a745;
        padding: 1rem;
        border-radius: 5px;
    }
    .access-allowed {
        background-color: #d4edda;
        border: 2px solid #28a745;
        padding: 1rem;
        border-radius: 8px;
        margin: 0.5rem 0;
    }
    .access-denied {
        background-color: #f8d7da;
        border: 2px solid #dc3545;
        padding: 1rem;
        border-radius: 8px;
        margin: 0.5rem 0;
    }
    .access-redacted {
        background-color: #fff3cd;
        border: 2px solid #ffc107;
        padding: 1rem;
        border-radius: 8px;
        margin: 0.5rem 0;
    }
</style>
""", unsafe_allow_html=True)

# Initialize session state
def init_session_state():
    if 'data_loader' not in st.session_state:
        st.session_state.data_loader = None
    if 'access_controller' not in st.session_state:
        st.session_state.access_controller = None
    if 'graph_rag' not in st.session_state:
        st.session_state.graph_rag = None
    if 'logger' not in st.session_state:
        st.session_state.logger = SystemLogger()
    if 'selected_user' not in st.session_state:
        st.session_state.selected_user = None
    if 'mode' not in st.session_state:
        st.session_state.mode = "OPA"

init_session_state()

@st.cache_resource
def load_components():
    """Load all system components"""
    loader = ABACDataLoader("data")
    loader.load_all()
    
    access_controller = AccessController(loader)
    graph_rag = GraphRAG(loader)
    
    return loader, access_controller, graph_rag

def display_user_info(user_profile):
    """Display selected user information"""
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("**Name**", user_profile['USER_NAME'])
    with col2:
        st.metric("**Role**", user_profile['ROLE_TITLE'])
    with col3:
        st.metric("**Department**", user_profile['DEPARTMENT_NAME'])
    with col4:
        st.metric("**Manager**", user_profile['MANAGER_NAME'])
    
    # Show access permissions
    with st.expander("View User's Access Permissions"):
        permissions = st.session_state.access_controller.get_user_permissions(
            user_profile['ROLE_TITLE'],
            user_profile['DEPARTMENT_NAME']
        )
        
        st.markdown("**Allowed Resource Types:**")
        for res_type in permissions['allowed_resources']:
            st.markdown(f"✅ {res_type}")
        
        if permissions['denied_resources']:
            st.markdown("\n**Restricted Resource Types:**")
            for res_type in permissions['denied_resources']:
                st.markdown(f"❌ {res_type}")

def process_query(user_profile, query, mode):
    """Process a query through the system"""
    
    start_time = time.time()
    
    # Step 1: Get user context from profile
    user_context = {
        'name': user_profile['USER_NAME'],
        'role': user_profile['ROLE_TITLE'],
        'department': user_profile['DEPARTMENT_NAME'],
        'manager': user_profile['MANAGER_NAME'],
        'role_family': user_profile['ROLE_FAMILY_NAME']
    }
    
    # Step 2: Access decision based on mode
    access_controller = st.session_state.access_controller
    
    if mode == "Baseline":
        # Baseline: Full access, no restrictions
        decision = {
            'allowed': True,
            'action': 'allow',
            'reason': 'Baseline mode - no policy enforcement',
            'accessible_databases': 'ALL',
            'restricted_databases': [],
            'matched_rules': []
        }
    else:
        # OPA: Policy-based access control
        decision = access_controller.check_access(
            user_context,
            query
        )
    
    # Step 3: Query GraphRAG with access restrictions
    graph_rag = st.session_state.graph_rag
    
    if decision['allowed']:
        # Get data from allowed databases only
        try:
            response = graph_rag.query(
                query=query,
                user_context=user_context,
                accessible_databases=decision.get('accessible_databases', 'ALL'),
                mode=mode
            )
        except Exception as e:
            st.error(f"Error querying GraphRAG: {e}")
            response = {
                'content': f"**Error**: Could not process query. {str(e)}",
                'sources': [],
                'databases_accessed': []
            }
    else:
        # Access denied
        response = {
            'content': "❌ **Access Denied**\n\nYou do not have permission to access the requested information.",
            'sources': [],
            'databases_accessed': []
        }
    
    # Calculate latency
    end_time = time.time()
    latency_ms = (end_time - start_time) * 1000
    
    # Step 4: Log the interaction
    log_entry = {
        'timestamp': datetime.now().isoformat(),
        'username': user_context['name'],
        'role': user_context['role'],
        'department': user_context['department'],
        'query': query,
        'mode': mode,
        'decision': decision['action'],
        'allowed': decision['allowed'],
        'reason': decision.get('reason', ''),
        'accessible_databases': decision.get('accessible_databases', []),
        'restricted_databases': decision.get('restricted_databases', []),
        'matched_rules': decision.get('matched_rules', []),
        'start_time': start_time,
        'end_time': end_time,
        'latency_ms': round(latency_ms, 2),
        'opa_decision': decision if mode == "OPA" else None,
        'databases_accessed': response.get('databases_accessed', [])
    }
    
    st.session_state.logger.log(log_entry)
    
    # Step 5: Return results
    return {
        'decision': decision,
        'response': response,
        'latency_ms': latency_ms,
        'log_entry': log_entry
    }

def display_results(results, mode):
    """Display query results"""
    
    decision = results['decision']
    response = results['response']
    latency = results['latency_ms']
    
    # Display mode indicator
    if mode == "Baseline":
        st.markdown('<div class="mode-baseline"><strong> BASELINE MODE</strong> - No policy enforcement, full database access</div>', 
                   unsafe_allow_html=True)
    else:
        st.markdown('<div class="mode-opa"> <strong>OPA MODE</strong> - Policy-based access control enforced</div>', 
                   unsafe_allow_html=True)
    
    st.markdown("---")
    
    # Display access decision
    st.markdown("### Access Decision")
    
    if decision['allowed']:
        st.markdown('<div class="access-allowed">', unsafe_allow_html=True)
        st.markdown("#### ✅ ACCESS GRANTED")
        st.markdown(f"**Reason:** {decision['reason']}")
        
        if mode == "OPA":
            if isinstance(decision.get('accessible_databases'), list):
                st.markdown(f"**Accessible Databases:** {', '.join(decision['accessible_databases'])}")
            else:
                st.markdown(f"**Accessible Databases:** {decision.get('accessible_databases', 'ALL')}")
            
            if decision.get('restricted_databases'):
                st.markdown(f"**Restricted Databases:** {', '.join(decision['restricted_databases'])}")
        else:
            st.markdown("**Accessible Databases:** ALL (no restrictions)")
        
        st.markdown('</div>', unsafe_allow_html=True)
    else:
        st.markdown('<div class="access-denied">', unsafe_allow_html=True)
        st.markdown("#### ❌ ACCESS DENIED")
        st.markdown(f"**Reason:** {decision['reason']}")
        
        if decision.get('restricted_databases'):
            st.markdown(f"**Requested databases not accessible:** {', '.join(decision['restricted_databases'])}")
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    # Display latency
    st.metric("Response Latency", f"{latency:.2f} ms")
    
    st.markdown("---")
    
    # Display response content
    st.markdown("### System Response")
    
    if decision['allowed']:
        st.markdown(response['content'])
        
        # Show sources if available
        if response.get('sources'):
            with st.expander("Information Sources"):
                for source in response['sources']:
                    st.markdown(f"- {source}")
        
        # Show databases accessed
        if response.get('databases_accessed'):
            with st.expander("Databases Accessed"):
                for db in response['databases_accessed']:
                    st.markdown(f"✓ {db}")
    else:
        st.error(response['content'])
    
    # Show policy rules applied (OPA mode only)
    if mode == "OPA" and decision.get('matched_rules'):
        with st.expander("Policy Rules Applied"):
            st.markdown("**Matched Rules from policy.rego:**")
            for rule in decision['matched_rules']:
                st.markdown(f"- `{rule}`")

def main():
    """Main application"""
    
    # Header
    st.markdown('<div class="main-header">GraphRAG Security with OPA Demo</div>', 
               unsafe_allow_html=True)
    
    # Load components
    if st.session_state.data_loader is None:
        with st.spinner("Loading system components..."):
            try:
                loader, access_controller, graph_rag = load_components()
                st.session_state.data_loader = loader
                st.session_state.access_controller = access_controller
                st.session_state.graph_rag = graph_rag
            except Exception as e:
                st.error(f"Error loading components: {e}")
                st.stop()
    
    loader = st.session_state.data_loader
    
    # Sidebar
    with st.sidebar:
        st.markdown("## Configuration")
        
        # Mode selection
        st.markdown("### Access Mode")
        mode = st.radio(
            "Select Mode",
            ["OPA", "Baseline"],
            index=0,
            help="OPA: Policy-enforced | Baseline: Unrestricted"
        )
        st.session_state.mode = mode
        
        if mode == "Baseline":
            st.warning("**Baseline Mode**\n\nNo access control - all queries have full database access. This represents an unprotected system.")
        else:
            st.success("**OPA Mode**\n\nPolicy-based access control enforced. Access restricted based on user role and department.")
        
        st.markdown("---")
        
        # System statistics
        st.markdown("### System Statistics")
        stats = loader.get_statistics()
        st.metric("Total Records", f"{stats['total_records']:,}")
        st.metric("Unique Roles", stats['unique_roles'])
        st.metric("Unique Resources", stats['unique_resources'])
        
        st.markdown("---")
        
        # Policy information
        with st.expander("View ABAC Policy Rules"):
            st.markdown("""
            **Access Control Rules (from policy.rego):**
            
            1. **IT_Support** → Engineering Tools, Cloud Storage, Monitoring
            2. **Software_Engineer** → Engineering Tools, Cloud Storage
            3. **Vertriebsleiter** → Sales Apps, CRM Database
            4. **Data_Scientist** → CRM Database, Finance Servers
            5. **Analyst** (IT) → Cloud Storage, Monitoring
            6. **System_Admin** → All Technical Resources
            7. **Projektleiter** → Broad Access (except HR)
            8. **Manager** → HR Portal, CRM
            9. **HR Department** → HR Portal, Employee Data
            10. **Finance Department** → Finance Servers, Reports
            
            **Default:** DENY (if no rule matches)
            """)
        
        st.markdown("---")
        
        # Log statistics
        st.markdown("### Session Logs")
        log_count = len(st.session_state.logger.get_logs())
        st.metric("Queries Logged", log_count)
        
        if log_count > 0:
            if st.button("Download Session Logs"):
                logs = st.session_state.logger.get_logs()
                logs_json = json.dumps(logs, indent=2)
                st.download_button(
                    "Download JSON",
                    logs_json,
                    f"session_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                    "application/json"
                )
    
    # Main panel
    st.markdown("---")
    
    # User selection
    profiles = loader.get_access_records()[
        ['USER_NAME', 'ROLE_TITLE', 'DEPARTMENT_NAME', 'MANAGER_NAME', 'ROLE_FAMILY_NAME']
    ].drop_duplicates()
    
    profile_options = [
        f"{row['USER_NAME']} ({row['ROLE_TITLE']}, {row['DEPARTMENT_NAME']})"
        for _, row in profiles.head(100).iterrows()
    ]
    
    selected_idx = st.selectbox(
        "Choose a user to simulate",
        range(len(profile_options)),
        format_func=lambda i: profile_options[i]
    )
    
    selected_profile = profiles.iloc[selected_idx]
    st.session_state.selected_user = selected_profile
    
    # Display user info
    display_user_info(selected_profile)
    
    st.markdown("---")
    
    # Query input
    role = selected_profile['ROLE_TITLE']
    
    example_queries = {
        'IT_Support': "Show me all engineering tools and their configurations.",
        'Software_Engineer': "What cloud storage resources are available for my projects?",
        'Vertriebsleiter': "Display sales performance data and customer information.",
        'Data_Scientist': "Access financial data for analysis and modeling.",
        'Analyst': "Show Cloud_Storage monitoring system metrics and analytics.",
        'Manager': "Display employee records and HR information.",
        'Projektleiter': "Show project resources and team assignments."
    }
    
    default_query = example_queries.get(role, "Show me information relevant to my role.")
    
    query = st.text_area(
        "Enter your query",
        value=default_query,
        height=100,
        help="Ask a question that requires database access"
    )
    
    st.markdown("---")
    
    # Submit button
    col1, col2 = st.columns([3, 1])
    
    with col1:
        submit = st.button("Submit Query", type="primary", use_container_width=True)
    
    with col2:
        if st.button("Clear", use_container_width=True):
            st.rerun()
    
    # Process query
    if submit:
        with st.spinner("Processing query..."):
            try:
                results = process_query(selected_profile, query, mode)
                
                st.markdown("---")
                display_results(results, mode)
                
                # Show comparison prompt
                if mode == "OPA":
                    st.info("💡 **Try Baseline Mode** to see the difference! Switch mode in the sidebar to see unrestricted access.")
                else:
                    st.info("💡 **Try OPA Mode** to see policy enforcement! Switch mode in the sidebar to see restricted access.")
            except Exception as e:
                st.error(f"Error processing query: {e}")
                st.exception(e)

if __name__ == "__main__":
    main()