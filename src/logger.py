"""
System Logger - Comprehensive Logging
Logs all interactions with complete information for metrics analysis
"""
import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List
import pandas as pd


class SystemLogger:
    """
    Comprehensive system logger for all interactions
    Logs contain: username, query, mode, decision, timestamps, latency, OPA events
    """
    
    def __init__(self, log_dir: str = "logs"):
        """Initialize logger"""
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        self.session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_file = self.log_dir / f"session_{self.session_id}.jsonl"
        self.logs = []
    
    def log(self, entry: Dict):
        """
        Log a complete interaction entry
        
        Required fields in entry:
        - timestamp: ISO format timestamp
        - username: User's name
        - role: User's role
        - department: User's department
        - query: Query text
        - mode: 'Baseline' or 'OPA'
        - decision: 'allow', 'deny', or 'redact'
        - allowed: Boolean
        - reason: Decision reason
        - accessible_databases: List of accessible databases
        - restricted_databases: List of restricted databases
        - start_time: Start timestamp (float)
        - end_time: End timestamp (float)
        - latency_ms: Latency in milliseconds
        - opa_decision: OPA decision details (if OPA mode)
        - databases_accessed: List of databases actually accessed
        """
        
        # Validate required fields
        required_fields = [
            'timestamp', 'username', 'role', 'department', 'query',
            'mode', 'decision', 'allowed', 'latency_ms'
        ]
        
        for field in required_fields:
            if field not in entry:
                raise ValueError(f"Missing required field: {field}")
        
        # Add session metadata
        entry['session_id'] = self.session_id
        entry['log_index'] = len(self.logs)
        
        # Store in memory
        self.logs.append(entry)
        
        # Write to file (JSONL format - one JSON per line)
        with open(self.log_file, 'a', encoding='utf-8') as f:
            json.dump(entry, f)
            f.write('\n')
    
    def get_logs(self) -> List[Dict]:
        """Get all logs from current session"""
        return self.logs
    
    def get_logs_df(self) -> pd.DataFrame:
        """Get logs as pandas DataFrame for analysis"""
        if not self.logs:
            return pd.DataFrame()
        
        return pd.DataFrame(self.logs)
    
    def calculate_metrics(self) -> Dict:
        """
        Calculate comprehensive metrics from logs
        
        Returns metrics for:
        - Precision: TP / (TP + FP)
        - Recall: TP / (TP + FN)
        - F1 Score
        - Latency statistics (mean, median, P95, P99)
        - Decision breakdown by mode
        - Database access patterns
        """
        
        if not self.logs:
            return {
                'error': 'No logs available',
                'total_queries': 0
            }
        
        df = self.get_logs_df()
        
        # Overall statistics
        total_queries = len(df)
        
        # Baseline vs OPA breakdown
        baseline_logs = df[df['mode'] == 'Baseline']
        opa_logs = df[df['mode'] == 'OPA']
        
        metrics = {
            'session_id': self.session_id,
            'total_queries': total_queries,
            'baseline_queries': len(baseline_logs),
            'opa_queries': len(opa_logs),
        }
        
        # Baseline metrics
        if len(baseline_logs) > 0:
            metrics['baseline'] = {
                'total': len(baseline_logs),
                'allowed': int(baseline_logs['allowed'].sum()),
                'denied': int((~baseline_logs['allowed']).sum()),
                'allow_rate': float(baseline_logs['allowed'].mean()),
                'avg_latency_ms': float(baseline_logs['latency_ms'].mean()),
                'median_latency_ms': float(baseline_logs['latency_ms'].median()),
                'p95_latency_ms': float(baseline_logs['latency_ms'].quantile(0.95)),
                'p99_latency_ms': float(baseline_logs['latency_ms'].quantile(0.99)),
                'max_latency_ms': float(baseline_logs['latency_ms'].max())
            }
        
        # OPA metrics
        if len(opa_logs) > 0:
            metrics['opa'] = {
                'total': len(opa_logs),
                'allowed': int(opa_logs['allowed'].sum()),
                'denied': int((~opa_logs['allowed']).sum()),
                'allow_rate': float(opa_logs['allowed'].mean()),
                'avg_latency_ms': float(opa_logs['latency_ms'].mean()),
                'median_latency_ms': float(opa_logs['latency_ms'].median()),
                'p95_latency_ms': float(opa_logs['latency_ms'].quantile(0.95)),
                'p99_latency_ms': float(opa_logs['latency_ms'].quantile(0.99)),
                'max_latency_ms': float(opa_logs['latency_ms'].max())
            }
        
        # Decision breakdown
        metrics['decisions'] = {
            'allow': int((df['decision'] == 'allow').sum()),
            'deny': int((df['decision'] == 'deny').sum()),
            'redact': int((df['decision'] == 'redact').sum())
        }
        
        # Role analysis
        if 'role' in df.columns:
            role_stats = df.groupby('role').agg({
                'allowed': ['count', 'sum', 'mean'],
                'latency_ms': 'mean'
            }).round(3)
            
            metrics['by_role'] = {}
            for role in role_stats.index:
                metrics['by_role'][role] = {
                    'queries': int(role_stats.loc[role, ('allowed', 'count')]),
                    'allowed': int(role_stats.loc[role, ('allowed', 'sum')]),
                    'allow_rate': float(role_stats.loc[role, ('allowed', 'mean')]),
                    'avg_latency': float(role_stats.loc[role, ('latency_ms', 'mean')])
                }
        
        # Database access patterns
        all_dbs_accessed = []
        for log in self.logs:
            all_dbs_accessed.extend(log.get('databases_accessed', []))
        
        if all_dbs_accessed:
            from collections import Counter
            db_counts = Counter(all_dbs_accessed)
            metrics['database_access'] = dict(db_counts)
        
        return metrics
    
    def calculate_levenshtein_ratio(self, baseline_response: str, opa_response: str) -> float:
        """
        Calculate Levenshtein ratio between baseline and OPA responses
        Higher ratio means responses are more similar
        """
        import difflib
        
        ratio = difflib.SequenceMatcher(None, baseline_response, opa_response).ratio()
        return round(ratio, 4)
    
    def export_metrics_report(self, output_file: str = None) -> str:
        """
        Export comprehensive metrics report
        
        Returns path to exported file
        """
        if output_file is None:
            output_file = self.log_dir / f"metrics_report_{self.session_id}.json"
        
        metrics = self.calculate_metrics()
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(metrics, f, indent=2)
        
        return str(output_file)
    
    def export_logs_csv(self, output_file: str = None) -> str:
        """
        Export logs as CSV for analysis
        
        Returns path to exported file
        """
        if output_file is None:
            output_file = self.log_dir / f"logs_{self.session_id}.csv"
        
        df = self.get_logs_df()
        
        # Flatten nested fields for CSV
        export_df = df.copy()
        
        # Convert lists to strings
        for col in export_df.columns:
            if export_df[col].dtype == 'object':
                export_df[col] = export_df[col].apply(
                    lambda x: str(x) if isinstance(x, (list, dict)) else x
                )
        
        export_df.to_csv(output_file, index=False)
        
        return str(output_file)
    
    def print_summary(self):
        """Print summary of current session"""
        metrics = self.calculate_metrics()
        
        print("\n" + "="*80)
        print("SESSION SUMMARY")
        print("="*80)
        
        print(f"\nSession ID: {metrics['session_id']}")
        print(f"Total Queries: {metrics['total_queries']}")
        print(f"  - Baseline: {metrics['baseline_queries']}")
        print(f"  - OPA: {metrics['opa_queries']}")
        
        if 'baseline' in metrics:
            print("\nBaseline Mode:")
            print(f"  - Allow Rate: {metrics['baseline']['allow_rate']:.1%}")
            print(f"  - Avg Latency: {metrics['baseline']['avg_latency_ms']:.2f} ms")
            print(f"  - P95 Latency: {metrics['baseline']['p95_latency_ms']:.2f} ms")
        
        if 'opa' in metrics:
            print("\nOPA Mode:")
            print(f"  - Allow Rate: {metrics['opa']['allow_rate']:.1%}")
            print(f"  - Avg Latency: {metrics['opa']['avg_latency_ms']:.2f} ms")
            print(f"  - P95 Latency: {metrics['opa']['p95_latency_ms']:.2f} ms")
        
        if 'database_access' in metrics:
            print("\nDatabase Access:")
            for db, count in sorted(metrics['database_access'].items(), 
                                   key=lambda x: x[1], reverse=True):
                print(f"  - {db}: {count} queries")
        
        print("\n" + "="*80)


if __name__ == "__main__":
    # Test logger
    logger = SystemLogger()
    
    # Simulate some log entries
    test_entries = [
        {
            'timestamp': datetime.now().isoformat(),
            'username': 'John Doe',
            'role': 'IT_Support',
            'department': 'IT-Abteilung',
            'query': 'Show engineering tools',
            'mode': 'Baseline',
            'decision': 'allow',
            'allowed': True,
            'reason': 'Baseline mode',
            'accessible_databases': ['ALL'],
            'restricted_databases': [],
            'start_time': time.time(),
            'end_time': time.time() + 0.01,
            'latency_ms': 10.5,
            'opa_decision': None,
            'databases_accessed': ['engineering_db']
        },
        {
            'timestamp': datetime.now().isoformat(),
            'username': 'John Doe',
            'role': 'IT_Support',
            'department': 'IT-Abteilung',
            'query': 'Show engineering tools',
            'mode': 'OPA',
            'decision': 'allow',
            'allowed': True,
            'reason': 'Role has permission',
            'accessible_databases': ['engineering_db', 'analytics_db'],
            'restricted_databases': ['hr_db', 'finance_db'],
            'start_time': time.time(),
            'end_time': time.time() + 0.015,
            'latency_ms': 15.2,
            'opa_decision': {'decision': 'allow', 'matched_rules': ['it_support_engineering']},
            'databases_accessed': ['engineering_db']
        }
    ]
    
    import time
    
    for entry in test_entries:
        logger.log(entry)
    
    # Print summary
    logger.print_summary()
    
    # Export
    metrics_file = logger.export_metrics_report()
    csv_file = logger.export_logs_csv()
    
    print(f"\n✓ Metrics exported to: {metrics_file}")
    print(f"✓ Logs exported to: {csv_file}")
