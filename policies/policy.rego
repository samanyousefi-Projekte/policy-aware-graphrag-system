package access.control

# ABAC (Attribute-Based Access Control) Policy
# For Amazon Employee Access Challenge Dataset
# Default: deny unless explicitly allowed
# Compatible with OPA v0.50+ (uses 'if' keyword and 'contains')

# Main decision point
default decision := "deny"

# Allow decision if any allow rule matches
decision := "allow" if {
    count(allow_rules) > 0
}

##############################################################################
# ALLOW RULES - Attribute-based access policies
##############################################################################

# Rule 1: IT Support can access Engineering Tools and Cloud Storage
allow_rules contains "it_support_engineering" if {
    input.user.role_title == "IT_Support"
    startswith(input.resource.name, "Engineering_Tool")
}

allow_rules contains "it_support_cloud" if {
    input.user.role_title == "IT_Support"
    startswith(input.resource.name, "Cloud_Storage")
}

# Rule 2: Software Engineers can access Engineering Tools
allow_rules contains "engineer_tools" if {
    input.user.role_title == "Software_Engineer"
    startswith(input.resource.name, "Engineering_Tool")
}

allow_rules contains "engineer_cloud" if {
    input.user.role_title == "Software_Engineer"
    startswith(input.resource.name, "Cloud_Storage")
}

# Rule 3: Vertriebsleiter (Sales Leaders) can access Sales Apps
allow_rules contains "sales_leader_apps" if {
    input.user.role_title == "Vertriebsleiter"
    startswith(input.resource.name, "Sales_App")
}

allow_rules contains "sales_leader_crm" if {
    input.user.role_title == "Vertriebsleiter"
    startswith(input.resource.name, "CRM_Database")
}

# Rule 4: Data Scientists can access databases and finance servers
allow_rules contains "data_scientist_databases" if {
    input.user.role_title == "Data_Scientist"
    startswith(input.resource.name, "CRM_Database")
}

allow_rules contains "data_scientist_finance" if {
    input.user.role_title == "Data_Scientist"
    startswith(input.resource.name, "Finanz_Server")
}

# Rule 5: Analysts in IT-Abteilung can access Cloud Storage
allow_rules contains "analyst_it_cloud" if {
    input.user.role_title == "Analyst"
    input.user.department_name == "IT-Abteilung"
    startswith(input.resource.name, "Cloud_Storage")
}

allow_rules contains "analyst_it_monitoring" if {
    input.user.role_title == "Analyst"
    input.user.department_name == "IT-Abteilung"
    startswith(input.resource.name, "Monitoring_System")
}

# Rule 6: System Admins have broad access to technical resources
allow_rules contains "sysadmin_technical" if {
    input.user.role_title == "System_Admin"
    resource_is_technical
}

resource_is_technical if {
    startswith(input.resource.name, "Engineering_Tool")
}

resource_is_technical if {
    startswith(input.resource.name, "Monitoring_System")
}

resource_is_technical if {
    startswith(input.resource.name, "Cloud_Storage")
}

resource_is_technical if {
    startswith(input.resource.name, "CRM_Database")
}

# Rule 7: Projektleiter (Project Managers) have broad access
allow_rules contains "projektleiter_broad" if {
    input.user.role_title == "Projektleiter"
    not startswith(input.resource.name, "HR_Portal")
}

# Rule 8: Managers have access to HR Portal and CRM
allow_rules contains "manager_hr" if {
    input.user.role_title == "Manager"
    startswith(input.resource.name, "HR_Portal")
}

allow_rules contains "manager_crm" if {
    input.user.role_title == "Manager"
    startswith(input.resource.name, "CRM_Database")
}

# Rule 9: Forschung (Research) department can access Finanz_Server
allow_rules contains "research_finance" if {
    input.user.department_name == "Forschung"
    startswith(input.resource.name, "Finanz_Server")
}

# Rule 10: IT-Abteilung department has access to technical infrastructure
allow_rules contains "it_dept_infrastructure" if {
    input.user.department_name == "IT-Abteilung"
    resource_is_technical
}

# Rule 11: Vertrieb department can access Sales and CRM resources
allow_rules contains "sales_dept_resources" if {
    input.user.department_name == "Vertrieb"
    startswith(input.resource.name, "Sales_App")
}

allow_rules contains "sales_dept_crm" if {
    input.user.department_name == "Vertrieb"
    startswith(input.resource.name, "CRM_Database")
}

# Rule 12: Intranet pages accessible to most roles (except restricted)
allow_rules contains "intranet_general" if {
    startswith(input.resource.name, "Intranet_Page")
    not input.user.role_title == "External_Contractor"
}

# Rule 13: HR Portal restricted to HR and Management roles
allow_rules contains "hr_portal_access" if {
    startswith(input.resource.name, "HR_Portal")
    hr_or_management_role
}

hr_or_management_role if {
    input.user.role_title == "Manager"
}

hr_or_management_role if {
    input.user.role_title == "Projektleiter"
}

hr_or_management_role if {
    input.user.department_name == "Personalwesen"
}

# Rule 14: Role family based access - Technical teams get technical resources
allow_rules contains "tech_family_resources" if {
    input.user.role_family_name == "Technisches_Team"
    resource_is_technical
}

# Rule 15: Management family has broad access except sensitive systems
allow_rules contains "management_family_broad" if {
    input.user.role_family_name == "Management"
    not startswith(input.resource.name, "HR_Portal")
}

##############################################################################
# AUDIT METADATA - Returned with decisions for logging
##############################################################################

# Metadata about the decision
metadata := {
    "matched_rules": matched_rules,
    "user_role": input.user.role_title,
    "user_department": input.user.department_name,
    "resource": input.resource.name,
    "timestamp": time.now_ns()
}

# Collect all matched rules
matched_rules contains rule_name if {
    allow_rules[rule_name]
}
