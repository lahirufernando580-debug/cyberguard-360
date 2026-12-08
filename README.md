# CyberGuard 360

An **Odoo 19-based Cybersecurity Management Platform** designed to help organizations monitor, manage, and report on cybersecurity operations, compliance, and risk directly within their Odoo ERP environment.

---

## 🚀 Overview

CyberGuard 360 integrates cybersecurity workflows into Odoo 19, providing a centralized module for tracking security data, generating reports, and managing role-based access controls.

### Tech Stack
* **Framework:** Odoo 19
* **Backend:** Python (77.8%)
* **Frontend / Styling:** SCSS (15.5%), JavaScript (6.7%)

---

## 📁 Repository Structure

```text
cyberguard-360/
├── data/               # Initial master data, demo records, and scheduled actions
├── models/             # Core business logic and Odoo ORM models
├── report/             # QWeb PDF/HTML report templates and parsers
├── security/           # Access control lists (ir.model.access.csv) and record rules
├── static/             # Frontend assets (SCSS styles, JS components, icons)
├── views/              # XML views (form, tree/list, kanban, menus, and actions)
├── __init__.py         # Python package initialization
└── __manifest__.py     # Odoo module manifest and dependencies
