"""
Data Loader for ABAC Dataset
Loads and manages access records from the Amazon Employee Access Challenge dataset
"""
import pandas as pd
from pathlib import Path
from typing import Dict, List, Tuple

class ABACDataLoader:
    """
    Loads and manages ABAC-style access control dataset
    """
    
    def __init__(self, data_dir: str = "data"):
        """
        Initialize data loader
        
        Args:
            data_dir: Directory containing the CSV files
        """
        self.data_dir = Path(data_dir)
        self.access_records = None
        self.users = None
        self.managers = None
        self.resources = None
        self.departments = None
        self.roles = None
        self.families = None
        
    def load_all(self):
        """Load all CSV files"""
        print("Loading ABAC dataset...")
        
        # Load main access records
        access_path = self.data_dir / "access_records.csv"
        self.access_records = pd.read_csv(access_path)
        print(f"  ✓ Loaded {len(self.access_records)} access records")
        
        # Load mapping files (optional, for reference)
        try:
            self.users = pd.read_csv(self.data_dir / "users.csv")
            self.managers = pd.read_csv(self.data_dir / "managers.csv")
            self.resources = pd.read_csv(self.data_dir / "resources.csv")
            self.departments = pd.read_csv(self.data_dir / "departments.csv")
            self.roles = pd.read_csv(self.data_dir / "roles.csv")
            self.families = pd.read_csv(self.data_dir / "families.csv")
            print(f"  ✓ Loaded all mapping tables")
        except FileNotFoundError as e:
            print(f"  ⚠ Some mapping files not found: {e}")
        
        return self
    
    def get_access_records(self, limit: int = None) -> pd.DataFrame:
        """
        Get access records dataframe
        
        Args:
            limit: Optional limit on number of records
            
        Returns:
            DataFrame with access records
        """
        if self.access_records is None:
            self.load_all()
        
        if limit:
            return self.access_records.head(limit)
        return self.access_records
    
    def get_record_by_index(self, idx: int) -> Dict:
        """
        Get a single access record as dictionary
        
        Args:
            idx: Row index
            
        Returns:
            Dictionary with access record attributes
        """
        if self.access_records is None:
            self.load_all()
        
        record = self.access_records.iloc[idx]
        return record.to_dict()
    
    def get_user_attributes(self, user_name: str = None, idx: int = None) -> Dict:
        """
        Get user attributes for access control decision
        
        Args:
            user_name: User name to lookup
            idx: Or index in access_records to get user from
            
        Returns:
            Dictionary with user attributes for policy evaluation
        """
        if self.access_records is None:
            self.load_all()
        
        if idx is not None:
            record = self.access_records.iloc[idx]
        elif user_name:
            # Find first record with this user
            records = self.access_records[self.access_records['USER_NAME'] == user_name]
            if len(records) == 0:
                return None
            record = records.iloc[0]
        else:
            raise ValueError("Must provide user_name or idx")
        
        return {
            'user_name': record['USER_NAME'],
            'manager_name': record['MANAGER_NAME'],
            'role_title': record['ROLE_TITLE'],
            'role_family_name': record['ROLE_FAMILY_NAME'],
            'department_name': record['DEPARTMENT_NAME'],
            'role_code': record['ROLE_CODE'],
            'role_family': record['ROLE_FAMILY'],
            'role_deptname': record['ROLE_DEPTNAME'],
            'role_rollup_1': record['ROLE_ROLLUP_1'],
            'role_rollup_2': record['ROLE_ROLLUP_2']
        }
    
    def create_access_request(self, idx: int) -> Dict:
        """
        Create an access request object from a record
        
        Args:
            idx: Index of record
            
        Returns:
            Dictionary representing an access request with user attrs and resource
        """
        if self.access_records is None:
            self.load_all()
        
        record = self.access_records.iloc[idx]
        
        return {
            'user': {
                'name': record['USER_NAME'],
                'role_title': record['ROLE_TITLE'],
                'role_family_name': record['ROLE_FAMILY_NAME'],
                'department_name': record['DEPARTMENT_NAME'],
                'manager_name': record['MANAGER_NAME'],
                'role_code': int(record['ROLE_CODE']),
                'role_family': int(record['ROLE_FAMILY']),
                'role_deptname': int(record['ROLE_DEPTNAME']),
                'role_rollup_1': int(record['ROLE_ROLLUP_1']),
                'role_rollup_2': int(record['ROLE_ROLLUP_2'])
            },
            'resource': {
                'name': record['RESOURCE_NAME'],
                'resource_id': int(record['RESOURCE'])
            },
            'ground_truth': {
                'action': 'allow' if record['ACTION'] == 1 else 'deny'
            },
            'metadata': {
                'record_index': idx,
                'mgr_id': int(record['MGR_ID'])
            }
        }
    
    def get_unique_roles(self) -> List[str]:
        """Get list of unique role titles"""
        if self.access_records is None:
            self.load_all()
        return sorted(self.access_records['ROLE_TITLE'].unique().tolist())
    
    def get_unique_departments(self) -> List[str]:
        """Get list of unique departments"""
        if self.access_records is None:
            self.load_all()
        return sorted(self.access_records['DEPARTMENT_NAME'].unique().tolist())
    
    def get_unique_resources(self) -> List[str]:
        """Get list of unique resources"""
        if self.access_records is None:
            self.load_all()
        return sorted(self.access_records['RESOURCE_NAME'].unique().tolist())
    
    def find_records(self, role_title: str = None, department: str = None, 
                     resource: str = None) -> pd.DataFrame:
        """
        Find records matching criteria
        
        Args:
            role_title: Filter by role title
            department: Filter by department
            resource: Filter by resource name
            
        Returns:
            Filtered DataFrame
        """
        if self.access_records is None:
            self.load_all()
        
        df = self.access_records
        
        if role_title:
            df = df[df['ROLE_TITLE'] == role_title]
        if department:
            df = df[df['DEPARTMENT_NAME'] == department]
        if resource:
            df = df[df['RESOURCE_NAME'] == resource]
        
        return df
    
    def get_statistics(self) -> Dict:
        """Get dataset statistics"""
        if self.access_records is None:
            self.load_all()
        
        total_records = len(self.access_records)
        allow_count = (self.access_records['ACTION'] == 1).sum()
        deny_count = (self.access_records['ACTION'] == 0).sum()
        
        return {
            'total_records': total_records,
            'allow_count': int(allow_count),
            'deny_count': int(deny_count),
            'allow_rate': float(allow_count / total_records),
            'unique_users': self.access_records['USER_NAME'].nunique(),
            'unique_resources': self.access_records['RESOURCE_NAME'].nunique(),
            'unique_roles': self.access_records['ROLE_TITLE'].nunique(),
            'unique_departments': self.access_records['DEPARTMENT_NAME'].nunique()
        }


if __name__ == "__main__":
    # Test the loader
    loader = ABACDataLoader("data")
    loader.load_all()
    
    print("\nDataset Statistics:")
    stats = loader.get_statistics()
    for key, value in stats.items():
        print(f"  {key}: {value}")
    
    print("\nSample Access Request:")
    request = loader.create_access_request(0)
    print(f"  User: {request['user']['name']}")
    print(f"  Role: {request['user']['role_title']}")
    print(f"  Department: {request['user']['department_name']}")
    print(f"  Resource: {request['resource']['name']}")
    print(f"  Ground Truth: {request['ground_truth']['action']}")
