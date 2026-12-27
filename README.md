# access-governance-lab

Checking who can do what in a Salesforce org. This is a segregation of duties (SoD) conflict check and a role-to-permission matrix, built on a free Salesforce Developer Edition org with a small accounts payable setup. The findings, ratings and fixes are written up in the [risk report](reports/sod-risk-report.pdf).

## The lab org
force-app has the Salesforce metadata:
- Three custom objects for accounts payable: Vendor__c (with a bank account field), Invoice__c and Payment__c (with an Approved__c checkbox). Field history is on for the bank account and for the payment's amount, invoice and Approved__c.
- An Approve_Payments custom permission and a validation rule on Payment__c, so only someone with that permission can approve a payment. I tested it with my admin account and it got blocked, which is what I wanted. Being an admin isn't the same as being an approver.
- A second validation rule that locks the amount and invoice once a payment is approved. To change either one you have to uncheck Approved first, and then someone with Approve Payments has to approve it again.
- Six permission sets: AP_Vendor_Maintenance, AP_Invoice_Entry, AP_Payment_Approval, Report_Export, View_All_Data and User_Admin. The last two wouldn't deploy at first, because View All Data and Manage Users need other permissions turned on with them. In December I took Manage Users and the profile, role, sharing and login policy permissions back out of User_Admin, so it only covers day to day user maintenance and assigning permission sets now.
- Data Classification on the custom fields. The vendor bank account is Restricted with the PII compliance group and the rest are Internal.
- Five roles: AP_Clerk, AP_Manager, Vendor_Data, IT_Support and Sales_Analyst.
- Field access for the admin profile. Deploying the fields doesn't give anyone access to them, so my first query failed with "No such column" until I added this.

![validation rule](screenshots/validation-rule.png)

setup_lab.py creates six test users with a role and permission sets each. Some of them get access they shouldn't have on purpose, so the analyzer has something to find. One of them (cnguyen) left the company and was deactivated, but nobody removed their permission sets.

```
sf org login web --alias aglab
sf project deploy start --source-dir force-app --target-org aglab
python setup_lab.py
```

All the Python goes through the sf CLI (org.py), so the code never sees a password or token. It uses the aglab alias unless SF_TARGET_ORG says otherwise. The usernames use a made up domain and the results only show user aliases.

## Rules
rules/sod_rules.csv has seven SoD rules. Each rule has two sides, and a user breaks it if they have at least one permission from each side. Permissions are written as short tokens:
- Vendor__c:create for object access
- Vendor__c.Bank_Account__c:edit for field access
- perm:ViewAllData for system permissions
- custom:Approve_Payments for custom permissions

For example SOD-02 is Vendor__c.Bank_Account__c:edit against custom:Approve_Payments. It's Critical because that person could change a vendor's bank account to their own and then approve the payment. AP_Vendor_Maintenance gives edit on the bank account and AP_Payment_Approval gives Approve Payments, so anyone with both of them breaks SOD-02.

![vendor bank account access](screenshots/vendor-bank-account-access.png)
![approve payments permission](screenshots/approve-payments-permission.png)

SOD-07 covers the admin problem from the first run. Anyone who can edit or assign permission sets, or turn off the validation rules, and can also enter AP data can give themselves approval or get around it.

rules/role_policy.csv lists which permission sets each role is allowed to have. rules/ai_features.csv has name patterns for Salesforce's AI permission sets (Agentforce, Copilot, Einstein prompt templates and Data Cloud), and none of them are in the role policy.

## How the analyzer works
```
python analyze.py --out reports/first-run
```

- It pulls every permission set assignment. In Salesforce every profile has a permission set behind it, so this gets profile access too. Permission set groups work the same way.
- It reads what each permission set grants (system, object, field and custom permissions) and adds it all up for each user, keeping track of where each permission came from. So a conflict says "custom:Approve_Payments from AP_Payment_Approval" and you know which assignment to remove.
- Field access only counts if the object access is there too. Edit on Bank_Account__c does nothing without create or edit on Vendor__c (or Modify All Data), and read needs read on the object, View All Data or Modify All Data.
- It writes user_matrix.csv (every user against every permission) and role_matrix.csv (what each role gets from the permission sets the policy allows).
- It checks every user against the SoD rules. It checks every role too, so a role that breaks a rule by design would show up.
- It also flags privileged system permissions, inactive users who still have permission sets, access outside the role policy and users that have no role in the policy.
- It reads each custom field's Data Classification into data_classification.csv, lists the fields that don't have one, and flags anyone who can read a Confidential, Restricted or MissionCritical field and also has Export Reports.
- It flags AI permission sets that the role policy doesn't allow.
- Frozen users show as frozen in the active column.

The tests don't need an org:

```
python test_analyze.py
```

output/ is the default results folder and it's in .gitignore, so only the runs in reports get pushed.

## First run
The first run found 10 SoD conflicts across 7 users and 13 other findings (reports/first-run). All the access I planted showed up. The worst was jpatel, an AP manager with vendor maintenance on top of payment approval, which breaks SOD-02.

It also found things I didn't plant:
- A second System Administrator (OEPIC) that came with the Developer Edition org. Nobody uses it, but it has full access.
- The Standard User and Standard Platform User profiles give Export Reports to everyone. That means my Report_Export permission set doesn't control anything, because Salesforce permissions only add up and a permission set can't take one away. Standard profiles can't be edited either.
- Salesforce's analytics integration user has View All Data from its locked profile.
- My admin account came with 5 extra permission sets for the AI features.

The admins only got flagged for SOD-04 and SOD-06, because they don't have the Approve Payments permission. But an admin can switch off the validation rule or give themselves AP_Payment_Approval, so in practice they can break every rule. The analyzer didn't catch that at the time, so it went in the report as its own finding. SOD-07 covers it now.

## Fixing it
reports/remediation-plan.csv lists each change: remove a permission set, freeze a user, or accept the risk with a reason. remediate.py carries it out. Without --apply it only prints what it would do.

```
python remediate.py
python remediate.py --apply
```

It removed six permission set assignments and froze OEPIC. I froze it instead of deactivating it in case the org needs it. My admin account and the integration user are accepted, with field history and the setup audit trail as the checks on the admin. Running it a second time changes nothing.

## After the fix
```
python analyze.py --out reports/after-fix
```

This run found 4 conflicts across 2 users, all Medium, and 6 other findings. Everything left is on the two admin accounts (OEPIC frozen, mine accepted) and the integration user, and nobody has access outside the role policy anymore. The Export Reports problem is still open. The fix is custom profiles without it, so Report_Export is the only way to get it.

## December follow-up
I came back to the org in December to tighten the analyzer (field read access, the object check behind field permissions, SOD-07, data classification and AI permission sets) and fix a few gaps in the org: locking approved payments, field history on the payment, letting AP_Invoice_Entry create payments, trimming User_Admin and classifying the bank account.

```
python analyze.py --out reports/second-run
sf project deploy start --source-dir force-app --target-org aglab
python remediate.py --apply
python analyze.py --out reports/second-after-fix
```

reports/second-run found 6 conflicts, all on the two admins. Two of them are High, and those are SOD-07. It also found 10 other findings, and three were new:
- tek and OEPIC had AI permission sets that no role is approved for. remediate.py removed the four on tek and GenieAdmin on OEPIC.
- srivera (Vendor_Data) can read the bank account and has Export Reports from the Standard Platform User profile, so they can export every vendor's bank account in a report. It's the Export Reports problem from October, but the bank account is Restricted PII, so I raised F-08 from Medium to High.
- The other five fields had no classification. I classified them Internal and deployed that before the after-fix run.

reports/second-after-fix has the same 6 conflicts and 8 other findings. The conflicts are all on the admins, and the accepted risks in remediation-plan.csv now have a risk_owner and an expires date (using VP Finance as a placeholder owner until 2027-03-31 for tek). remediate.py prints both and flags an acceptance once it has expired.

To test the payment lock I gave my admin account AP_Payment_Approval for a minute, approved a test payment and tried to change the amount and the invoice. Both got blocked. Unchecking Approved and changing the amount in the same save worked, and field history caught both changes. Then I took the permission set back off.

Tracking field read access also caught a mistake in the October report. I wrote that mlee could read vendor bank accounts with View All Data. View All Data doesn't get around field-level security, and nothing mlee had gave read on that field. The report is fixed in version 2.0.

## Review workflow
The review as a Visio swimlane, across the org, analyze.py, remediate.py, the access reviewer and the risk owner ([diagrams/sod-review.vsdx](diagrams/sod-review.vsdx)).

![SoD review swimlane](diagrams/sod-review.png)

The scripts pull the effective permissions, flag the findings and make the removals and freezes in remediation-plan.csv. The metadata fixes, like the payment lock and the field classifications, go in separately with sf project deploy start. Grouping and rating the findings, writing the plan, signing off on accepted risks with an expiry date and comparing the two runs are done by hand. In this lab I played both people, but in a real org the risk owner has to be someone else, or people end up approving their own exceptions.

## Risk report
[reports/sod-risk-report.pdf](reports/sod-risk-report.pdf) has the scope, method and rules, then a rating for each of the 12 findings (likelihood and impact), who owns it, the fix, what risk is left, and recommendations. Version 2.0 adds the December follow-up and a revision history.

## Not covered
The analyzer looks at what a user can do, not which records they can see, so record sharing isn't covered. Apex and flows that run in system mode, and login settings like MFA, aren't covered either.
