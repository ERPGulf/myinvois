"""Move the LHDN client secret from the plain Data field to an encrypted Password field"""

import frappe
from frappe.custom.doctype.custom_field.custom_field import create_custom_field
from frappe.utils.password import set_encrypted_password

OLD_FIELD = "custom_client_secret"
NEW_FIELD = "custom_client_secret_encrypted"


def execute():
    """Copy each company's client secret into the Password field, then clear and remove the old field."""
    # Fixtures sync after patches, so make sure the new field exists first.
    create_custom_field(
        "Company",
        {
            "fieldname": NEW_FIELD,
            "label": "Client Secret",
            "fieldtype": "Password",
            "insert_after": "custom_client_id",
            "module": "Myinvois Erpgulf",
        },
    )

    if frappe.db.has_column("Company", OLD_FIELD):
        companies = frappe.get_all(
            "Company",
            filters={OLD_FIELD: ["is", "set"]},
            fields=["name", OLD_FIELD],
        )
        for company in companies:
            secret = company.get(OLD_FIELD)
            set_encrypted_password("Company", company.name, secret, NEW_FIELD)
            # A Password column holds only asterisks; the value is in __Auth.
            frappe.db.set_value(
                "Company",
                company.name,
                {NEW_FIELD: "*" * len(secret), OLD_FIELD: None},
                update_modified=False,
            )

    if frappe.db.exists("Custom Field", "Company-" + OLD_FIELD):
        frappe.delete_doc("Custom Field", "Company-" + OLD_FIELD, ignore_permissions=True)
