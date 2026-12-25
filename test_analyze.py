from analyze import assigned_names, conflicts, effective, load_ai_features, load_rules, other_findings, role_access, status


def assignment(user, ps_id, name, profile=None):
    return {"AssigneeId": user, "PermissionSetId": ps_id, "PermissionSetGroup": None,
            "PermissionSet": {"Name": name, "IsOwnedByProfile": profile is not None,
                              "Profile": {"Name": profile} if profile else None}}


rules = load_rules("rules/sod_rules.csv")
grants = {
    "p1": {"perm:ExportReport"},
    "vm": {"Vendor__c:create", "Vendor__c:edit", "Vendor__c.Bank_Account__c:edit"},
    "pa": {"custom:Approve_Payments", "Payment__c:edit"},
    "ua": {"perm:AssignPermissionSets"},
}
assignments = [
    assignment("u1", "p1", "ignored", profile="Standard User"),
    assignment("u1", "vm", "AP_Vendor_Maintenance"),
    assignment("u1", "pa", "AP_Payment_Approval"),
    assignment("u2", "pa", "AP_Payment_Approval"),
    assignment("u3", "ua", "User_Admin"),
    assignment("u3", "pa", "AP_Payment_Approval"),
]

# access from the profile and permission sets is added up, and we keep where it came from
u1 = effective("u1", assignments, grants)
assert u1["perm:ExportReport"] == {"profile: Standard User"}
assert u1["Vendor__c:create"] == {"AP_Vendor_Maintenance"}
assert effective("nobody", assignments, grants) == {}

# field permissions only count with access to the object
grants["fo"] = {"Vendor__c.Bank_Account__c:edit", "Vendor__c.Bank_Account__c:read", "Vendor__c:read"}
grants["va"] = {"perm:ViewAllData", "Payment__c.Amount__c:read"}
field_only = effective("u4", [assignment("u4", "fo", "Field_Only")], grants)
assert "Vendor__c.Bank_Account__c:read" in field_only
assert "Vendor__c.Bank_Account__c:edit" not in field_only
assert "Payment__c.Amount__c:read" in effective("u5", [assignment("u5", "va", "View_All_Data")], grants)

# an assignment that isn't active gives nothing
expired = assignment("u6", "pa", "AP_Payment_Approval")
expired["IsActive"] = False
assert effective("u6", [expired], grants) == {}
assert assigned_names("u6", [expired]) == []

# vendor maintenance + payment approval breaks SOD-01 and SOD-02
found = {rule["id"] for rule, a, b in conflicts(u1, rules)}
assert found == {"SOD-01", "SOD-02"}

# approving on its own is fine
assert conflicts(effective("u2", assignments, grants), rules) == []

# either side token is enough: assign permission sets counts the same as manage users
assert [rule["id"] for rule, a, b in conflicts(effective("u3", assignments, grants), rules)] == ["SOD-05"]

# someone who can assign permission sets and enter invoices can make themselves the approver
grants["ad"] = {"perm:AssignPermissionSets", "Invoice__c:create"}
admin_like = effective("u7", [assignment("u7", "ad", "Admin_Like")], grants)
assert [rule["id"] for rule, a, b in conflicts(admin_like, rules)] == ["SOD-07"]

# what a role is meant to have comes only from its allowed permission sets
roles = role_access({"AP_Manager": ["AP_Payment_Approval"], "Typo": ["Not_A_Set"]},
                    {"AP_Payment_Approval": "pa"}, grants)
assert roles["AP_Manager"] == grants["pa"]
assert roles["Typo"] == set()

policy = {"AP_Clerk": ["AP_Invoice_Entry"]}
clerk = {"IsActive": True, "UserRole": {"DeveloperName": "AP_Clerk"}}
leaver = {"IsActive": False, "UserRole": {"DeveloperName": "AP_Clerk"}}
no_role = {"IsActive": True, "UserRole": None}

assert other_findings(clerk, {}, ["AP_Invoice_Entry"], policy) == []
assert [k for k, d in other_findings(clerk, {}, ["AP_Invoice_Entry", "View_All_Data"], policy)] == \
    ["access outside the role policy"]
assert "inactive user still has access" in [k for k, d in other_findings(leaver, {}, ["AP_Invoice_Entry"], policy)]
assert [k for k, d in other_findings(no_role, {}, ["GenieAdmin"], policy)] == ["not covered by the role policy"]
assert [k for k, d in other_findings(no_role, {"perm:ModifyAllData": {"profile: System Administrator"}}, [], policy)] == \
    ["privileged access"]

# reading a restricted field is only a finding together with export reports
bank = "Vendor__c.Bank_Account__c"
reader = {bank + ":read": {"AP_Vendor_Maintenance"}}
assert other_findings(clerk, reader, ["AP_Invoice_Entry"], policy, [bank]) == []
exporter = dict(reader, **{"perm:ExportReport": {"profile: Standard User"}})
kinds = [k for k, d in other_findings(clerk, exporter, ["AP_Invoice_Entry"], policy, [bank])]
assert kinds == ["can export restricted data"]
assert other_findings(clerk, exporter, ["AP_Invoice_Entry"], policy) == []

# ai permission sets get flagged unless the role policy allows them
ai_features = load_ai_features("rules/ai_features.csv")
kinds = [k for k, d in other_findings(no_role, {}, ["CopilotSalesforceAdmin", "ServiceUserPsl"], policy, (), ai_features)]
assert kinds == ["AI feature access outside policy", "not covered by the role policy"]
allowed = {"AP_Clerk": ["AP_Invoice_Entry", "EinsteinGPTPromptTemplateUser"]}
assert other_findings(clerk, {}, ["AP_Invoice_Entry", "EinsteinGPTPromptTemplateUser"], allowed, (), ai_features) == []

# frozen only matters for an active user, inactive wins
assert status(clerk) == "yes"
assert status({"IsActive": True, "frozen": True}) == "frozen"
assert status({"IsActive": False, "frozen": True}) == "no"

print("all tests passed")
