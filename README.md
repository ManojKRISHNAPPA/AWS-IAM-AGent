# AWS IAM Access Management Agent

A Streamlit application for managing **inline IAM policies** on existing AWS
users and roles, plus approval-gated IAM user deletion. Requests are
interpreted by an LLM and validated against AWS. Read-only checks and listings
run immediately; policy changes and user deletion require explicit approval.

## What it supports

- Add an inline policy to an existing IAM user or role.
- Remove an existing inline policy from a user or role.
- Delete an IAM user after approval, including its credentials and attached
  access associations.
- List inline policies for a user or role.
- List IAM users or roles in the configured AWS account.
- View the active request and result; approve or reject write requests.
- Store request and audit events in PostgreSQL. Audit events are retained in
  the database and are not displayed in the UI.

This application does **not** create users or delete roles. It does not provide
standalone group or managed-policy management. Deleting a user removes that
user's group memberships and detaches the user's managed policies; it does not
delete groups or managed policy documents. The permission lookup currently
lists inline policies only; it does not calculate effective permissions or
include managed policies, group policies, resource policies, permission
boundaries, SCPs, or session policies.

## Architecture

```mermaid
flowchart LR
    U[Requester / approver] --> UI[Streamlit UI]
    UI --> AG[LangGraph workflow]
    AG --> LLM[OpenAI structured output]
    LLM --> V[Validate existing IAM principal]
    V -->|Request| DB[(PostgreSQL)]
    V -->|Validation error| DB
    UI -->|Read-only request| IAM[AWS IAM API]
    UI -->|Approval decision| DB
    UI -->|Approved write request| IAM[AWS IAM API]
    IAM -->|Result| DB
    DB --> UI
```

### Request and approval flow

```mermaid
sequenceDiagram
    actor Requester
    participant UI as Streamlit
    participant Agent as LangGraph / OpenAI
    participant AWS as AWS IAM
    participant DB as PostgreSQL

    Requester->>UI: Describe permission operation
    UI->>Agent: Interpret request
    Agent-->>UI: Structured IAM request
    UI->>AWS: Confirm user or role exists
    AWS-->>UI: Validation result
    UI->>DB: Save request and audit event
    alt Read-only check/list
        UI->>AWS: List users/roles or inline policies
        AWS-->>UI: Results
        UI->>DB: Save result and completed status
    else Add/remove inline policy or delete IAM user
        UI-->>Requester: Show proposed change for approval
        Requester->>UI: Approve or reject
        alt Approved
            UI->>AWS: Put/delete inline policy or delete IAM user
            AWS-->>UI: Operation result
            UI->>DB: Save status and audit event
        else Rejected
            UI->>DB: Record rejection
        end
    end
```

## Requirements

- Python 3.10 or later.
- PostgreSQL database reachable from the application. Connections use
  `sslmode=require`.
- AWS credentials configured through the standard Boto3 credential chain
  (environment variables, shared credentials/profile, or an attached role).
- An OpenAI API key with access to `gpt-4o-mini`.

IAM itself has no additional charge for these operations, but API usage for the
LLM may incur charges. AWS IAM permissions are still required for the selected
AWS account.

## Configuration

Create a `.env` file in the project directory (do not commit it):

```dotenv
OPENAI_API_KEY=your-openai-api-key

DB_HOST=localhost
DB_PORT=5432
DB_NAME=iam_agent
DB_USER=iam_agent
DB_PASSWORD=replace-with-a-secret
```

The application loads these variables with `python-dotenv`. AWS credentials
are not read from this file; configure them using the AWS SDK credential
provider chain. The app creates its `access_requests` and `audit_logs` tables
on startup.

## AWS IAM permissions

The AWS identity used by the app needs read permissions to validate/list
principals and inspect user resources, plus write permissions for approved
inline-policy changes and user deletion. A starting point is:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:GetUser",
        "iam:GetRole",
        "iam:ListUsers",
        "iam:ListRoles",
        "iam:DeleteLoginProfile",
        "iam:ListAccessKeys",
        "iam:DeleteAccessKey",
        "iam:ListSigningCertificates",
        "iam:DeleteSigningCertificate",
        "iam:ListSSHPublicKeys",
        "iam:DeleteSSHPublicKey",
        "iam:ListServiceSpecificCredentials",
        "iam:DeleteServiceSpecificCredential",
        "iam:ListMFADevices",
        "iam:DeactivateMFADevice",
        "iam:ListVirtualMFADevices",
        "iam:DeleteVirtualMFADevice",
        "iam:ListUserPolicies",
        "iam:GetUserPolicy",
        "iam:DeleteUserPolicy",
        "iam:ListAttachedUserPolicies",
        "iam:DetachUserPolicy",
        "iam:ListGroupsForUser",
        "iam:RemoveUserFromGroup",
        "iam:DeleteUserPermissionsBoundary",
        "iam:DeleteUser",
        "iam:ListRolePolicies",
        "iam:GetRolePolicy",
        "iam:PutUserPolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy"
      ],
      "Resource": "*"
    }
  ]
}
```

Restrict the resource scope to the intended users and roles where practical.
The exact permissions required depend on which principal types and actions
you use.

AWS Organizations service control policies (SCPs) can still deny these
operations. An explicit SCP deny cannot be overridden by adding an IAM
`Allow` to the application's identity. If deletion reports an SCP denial,
ask an AWS Organizations administrator to review the authorization details
and update the applicable policy. The app stops on the denial; it does not
try to bypass organizational controls.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Open the local URL printed by Streamlit. The sidebar's Requester / Approver
field is an audit label, **not authentication**. Do not expose this demo
application publicly without adding real authentication and authorization.

## Example requests

- `Add an S3 read-only inline policy named AppBucketRead to role AppRole for bucket my-app-data`
- `Remove inline policy AppBucketRead from role AppRole`
- `Check inline policies for IAM user senthil`
- `Show me all the users in the AWS account`
- `List all IAM roles`
- `Remove deepak user`

Read-only checks/listings run after validation without an approval step.
Adding/removing a policy or deleting a user creates a pending request; use
**Approve & Execute** or **Reject Request**. Deleting a user is irreversible:
the UI requires an additional confirmation and the operation deletes that
user's credentials and inline policies, detaches managed policies, removes
group memberships, and deletes the user. Groups and managed policy documents
are not deleted. For policy additions, use a new name and describe required
AWS actions and resources as precisely as possible; the proposed policy is
shown before approval. Reusing an existing inline policy name is rejected to
avoid accidental replacement.

## Data and operational notes

- Request records, statuses, and audit events are stored in PostgreSQL.
- Request history and audit history are not shown in the UI. Request statuses
  and audit events continue to be stored in PostgreSQL for direct database
  access.
- The AWS client, LLM client, and database initialization are cached for the
  app process to reduce Streamlit rerun overhead. Restart the app after changing
  credentials or configuration; IAM results are not cached.
- LangGraph keeps conversation context in process memory for the current
  Streamlit session so follow-up requests can resolve references. Use
  **Clear conversation memory** in the sidebar to discard it. Chat context is
  not written to PostgreSQL and is lost when the app process restarts. Request
  status and approval decisions remain in PostgreSQL and use the existing
  approve/reject UI.
- Permission checks run immediately after validation and currently return
  inline policy documents, not a fully evaluated set of effective permissions.
- Listing users or roles runs immediately after validation and is read-only.
- Deleting a user can partially remove credentials or associations if AWS
  rejects a cleanup step. The failure is recorded and shown; inspect the
  remaining user resources before retrying. Previously issued role sessions
  are not revoked by deleting the IAM user. References to the user in role
  trust policies or resource policies are not searched or removed.
- `active_until` is a legacy database column and is not currently used to
  schedule policy removal.
- `userdemo.sh` is a separate legacy script that creates IAM users and adds
  them to groups if manually run; it is not used by the Streamlit app.
- This is a demo application. The requester name field is user-editable and
  must not be treated as proof of identity or approval authority.
