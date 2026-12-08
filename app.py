
import os
import json
import re
from uuid import uuid4
from typing import Optional, Literal

import boto3
import psycopg2
import streamlit as st

from dotenv import load_dotenv
from psycopg2.extras import RealDictCursor, Json
from botocore.exceptions import ClientError

from pydantic import BaseModel, Field
from langchain_openai import ChatOpenAI
from langchain_core.messages import AIMessage, HumanMessage
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import StateGraph, START, END, MessagesState


# --------------------------------------------------
# 1. CONFIGURATION
# --------------------------------------------------

load_dotenv()

DB_CONFIG = {
    "host": os.getenv("DB_HOST"),
    "port": os.getenv("DB_PORT", "5432"),
    "dbname": os.getenv("DB_NAME"),
    "user": os.getenv("DB_USER"),
    "password": os.getenv("DB_PASSWORD"),
    "sslmode": "require",
}

@st.cache_resource
def create_iam_client():
    return boto3.client("iam")


iam = create_iam_client()

WRITE_ACTIONS = {"ADD_PERMISSION", "REMOVE_PERMISSION", "DELETE_USER"}
READ_ONLY_ACTIONS = {"CHECK_PERMISSIONS", "LIST_USERS", "LIST_ROLES"}

@st.cache_resource
def create_chat_model():
    return ChatOpenAI(
        model="gpt-4o-mini",
        temperature=0
    )


llm = create_chat_model()

@st.cache_resource
def create_memory_saver():
    return MemorySaver()


# --------------------------------------------------
# 2. DATABASE
# --------------------------------------------------

def get_connection():
    return psycopg2.connect(**DB_CONFIG)


def initialize_database():

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT pg_advisory_xact_lock("
                "hashtext('aws_iam_agent_initialize'))"
            )

            cur.execute("""
                CREATE TABLE IF NOT EXISTS access_requests (
                    id SERIAL PRIMARY KEY,
                    requester VARCHAR(100),
                    raw_request TEXT,
                    action VARCHAR(20),
                    principal_type VARCHAR(20),
                    principal_name VARCHAR(100),
                    policy_name VARCHAR(128),
                    policy_document JSONB,
                    result JSONB,
                    active_until DATE,
                    status VARCHAR(30),
                    validation_message TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)

            cur.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id SERIAL PRIMARY KEY,
                    request_id INTEGER REFERENCES access_requests(id),
                    event_type VARCHAR(100),
                    actor VARCHAR(100),
                    details JSONB,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)

            cur.execute("""
                ALTER TABLE access_requests
                ADD COLUMN IF NOT EXISTS principal_type VARCHAR(20),
                ADD COLUMN IF NOT EXISTS principal_name VARCHAR(100),
                ADD COLUMN IF NOT EXISTS policy_name VARCHAR(128),
                ADD COLUMN IF NOT EXISTS policy_document JSONB,
                ADD COLUMN IF NOT EXISTS result JSONB
            """)


@st.cache_resource
def initialize_database_once():
    initialize_database()
    return True


def add_audit(request_id, event_type, actor, details):

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO audit_logs
                (request_id, event_type, actor, details)
                VALUES (%s, %s, %s, %s)
            """, (
                request_id,
                event_type,
                actor,
                Json(details)
            ))


def get_request(request_id):

    with get_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "SELECT * FROM access_requests WHERE id = %s",
                (request_id,)
            )
            return cur.fetchone()


# --------------------------------------------------
# 3. PYDANTIC SCHEMA
# --------------------------------------------------

class IAMRequest(BaseModel):

    action: Literal[
        "ADD_PERMISSION",
        "REMOVE_PERMISSION",
        "DELETE_USER",
        "CHECK_PERMISSIONS",
        "LIST_USERS",
        "LIST_ROLES",
    ] = Field(
        description="IAM permission, user deletion, or principal-listing action"
    )

    principal_type: Literal["USER", "ROLE"] = Field(
        description="Whether the policy belongs to an IAM user or IAM role"
    )

    principal_name: str = Field(
        description="Existing IAM user/role name, or empty when listing principals"
    )

    policy_name: str = Field(
        description="Inline policy name, or empty when checking/listing"
    )

    policy_document_json: str = Field(
        description=(
            "JSON-encoded IAM policy object for ADD_PERMISSION; "
            "empty string for other actions"
        )
    )

    def model_post_init(self, __context):
        self.principal_name = self.principal_name.strip()
        self.policy_name = self.policy_name.strip()

        if self.action not in ("LIST_USERS", "LIST_ROLES") and not self.principal_name:
            raise ValueError("IAM principal name cannot be empty")
        if self.action == "LIST_USERS" and self.principal_type != "USER":
            raise ValueError("LIST_USERS must use principal_type USER")
        if self.action == "LIST_ROLES" and self.principal_type != "ROLE":
            raise ValueError("LIST_ROLES must use principal_type ROLE")
        if self.action == "DELETE_USER" and self.principal_type != "USER":
            raise ValueError("DELETE_USER must use principal_type USER")
        if self.action in ("LIST_USERS", "LIST_ROLES") and self.principal_name:
            raise ValueError("Principal name must be empty when listing principals")
        if self.action in ("ADD_PERMISSION", "REMOVE_PERMISSION") and not self.policy_name:
            raise ValueError("Inline policy name cannot be empty")
        if self.action not in ("ADD_PERMISSION", "REMOVE_PERMISSION") and self.policy_name:
            raise ValueError("Policy name must be empty for this action")
        if self.action != "ADD_PERMISSION" and self.policy_document_json:
            raise ValueError("Policy document must be empty for this action")
        if self.action == "ADD_PERMISSION":
            if not self.policy_document_json:
                raise ValueError("policy_document is required")
            try:
                policy_document = json.loads(self.policy_document_json)
            except json.JSONDecodeError as exc:
                raise ValueError("policy_document_json must contain valid JSON") from exc
            if not isinstance(policy_document, dict):
                raise ValueError("policy document must be a JSON object")
            if policy_document.get("Version") != "2012-10-17":
                raise ValueError("policy document must use Version '2012-10-17'")
            if not isinstance(policy_document.get("Statement"), list):
                raise ValueError("policy document must contain a Statement list")


# --------------------------------------------------
# 4. LANGGRAPH STATE
# --------------------------------------------------

class AgentState(MessagesState):

    message: str
    requester: str
    intent: Optional[dict]
    validation_error: Optional[str]
    error: Optional[str]
    request_id: Optional[int]


# --------------------------------------------------
# 5. LANGGRAPH NODES
# --------------------------------------------------

structured_llm = llm.with_structured_output(IAMRequest)


def inline_policy_exists(principal_type, principal_name, policy_name):

    try:
        if principal_type == "USER":
            iam.get_user_policy(
                UserName=principal_name,
                PolicyName=policy_name
            )
        else:
            iam.get_role_policy(
                RoleName=principal_name,
                PolicyName=policy_name
            )
        return True

    except ClientError as error:
        if error.response["Error"]["Code"] == "NoSuchEntity":
            return False
        raise


def list_iam_items(operation, result_key, **kwargs):

    paginator = iam.get_paginator(operation)
    return [
        item
        for page in paginator.paginate(**kwargs)
        for item in page.get(result_key, [])
    ]


def list_service_specific_credentials(username):

    credentials = []
    marker = None

    while True:
        params = {"UserName": username}
        if marker:
            params["Marker"] = marker

        response = iam.list_service_specific_credentials(**params)
        credentials.extend(response.get("ServiceSpecificCredentials", []))

        if not response.get("IsTruncated"):
            return credentials

        next_marker = response.get("Marker")
        if not next_marker or next_marker == marker:
            raise RuntimeError(
                "AWS returned an invalid service-credential pagination marker"
            )
        marker = next_marker


def delete_iam_user(username):

    user = iam.get_user(UserName=username)["User"]
    access_keys = list_iam_items(
        "list_access_keys",
        "AccessKeyMetadata",
        UserName=username
    )
    signing_certificates = list_iam_items(
        "list_signing_certificates",
        "Certificates",
        UserName=username
    )
    ssh_keys = list_iam_items(
        "list_ssh_public_keys",
        "SSHPublicKeys",
        UserName=username
    )
    service_credentials = list_service_specific_credentials(username)
    mfa_devices = list_iam_items(
        "list_mfa_devices",
        "MFADevices",
        UserName=username
    )
    virtual_mfa_devices = list_iam_items(
        "list_virtual_mfa_devices",
        "VirtualMFADevices",
        AssignmentStatus="Any"
    )
    virtual_mfa_serials = {
        device["SerialNumber"]
        for device in virtual_mfa_devices
    }
    inline_policies = list_iam_items(
        "list_user_policies",
        "PolicyNames",
        UserName=username
    )
    attached_policies = list_iam_items(
        "list_attached_user_policies",
        "AttachedPolicies",
        UserName=username
    )
    groups = list_iam_items(
        "list_groups_for_user",
        "Groups",
        UserName=username
    )

    removed = {
        "login_profile": False,
        "access_keys": 0,
        "signing_certificates": 0,
        "ssh_public_keys": 0,
        "service_specific_credentials": 0,
        "mfa_devices": 0,
        "virtual_mfa_devices": 0,
        "inline_policies": 0,
        "attached_managed_policies": 0,
        "group_memberships": 0,
        "permissions_boundary": False,
    }

    try:
        try:
            iam.delete_login_profile(UserName=username)
            removed["login_profile"] = True
        except ClientError as error:
            if error.response["Error"]["Code"] != "NoSuchEntity":
                raise

        for key in access_keys:
            iam.delete_access_key(
                UserName=username,
                AccessKeyId=key["AccessKeyId"]
            )
            removed["access_keys"] += 1

        for certificate in signing_certificates:
            iam.delete_signing_certificate(
                UserName=username,
                CertificateId=certificate["CertificateId"]
            )
            removed["signing_certificates"] += 1

        for key in ssh_keys:
            iam.delete_ssh_public_key(
                UserName=username,
                SSHPublicKeyId=key["SSHPublicKeyId"]
            )
            removed["ssh_public_keys"] += 1

        for credential in service_credentials:
            iam.delete_service_specific_credential(
                UserName=username,
                ServiceSpecificCredentialId=(
                    credential["ServiceSpecificCredentialId"]
                )
            )
            removed["service_specific_credentials"] += 1

        for device in mfa_devices:
            serial_number = device["SerialNumber"]
            iam.deactivate_mfa_device(
                UserName=username,
                SerialNumber=serial_number
            )
            removed["mfa_devices"] += 1

            if serial_number in virtual_mfa_serials:
                iam.delete_virtual_mfa_device(SerialNumber=serial_number)
                removed["virtual_mfa_devices"] += 1

        for policy_name in inline_policies:
            iam.delete_user_policy(
                UserName=username,
                PolicyName=policy_name
            )
            removed["inline_policies"] += 1

        for policy in attached_policies:
            iam.detach_user_policy(
                UserName=username,
                PolicyArn=policy["PolicyArn"]
            )
            removed["attached_managed_policies"] += 1

        for group in groups:
            iam.remove_user_from_group(
                UserName=username,
                GroupName=group["GroupName"]
            )
            removed["group_memberships"] += 1

        if user.get("PermissionsBoundary"):
            iam.delete_user_permissions_boundary(UserName=username)
            removed["permissions_boundary"] = True

        iam.delete_user(UserName=username)

    except ClientError as error:
        completed = ", ".join(
            f"{name}={value}"
            for name, value in removed.items()
            if value
        ) or "no cleanup steps"
        message = error.response["Error"]["Message"]
        details = f"User deletion stopped after {completed}. AWS error: {message}"
        normalized_message = message.lower()
        if (
            "explicit deny" in normalized_message
            and (
                "service control policy" in normalized_message
                or "scp" in normalized_message
            )
        ):
            details += (
                " An AWS Organizations SCP explicitly denies this IAM action; "
                "an IAM policy Allow cannot override that deny. Ask your AWS "
                "Organizations administrator to review the authorization "
                "details and update the applicable SCP before retrying."
            )
            if any(removed.values()):
                details += (
                    " Some resources were already removed; inspect the user "
                    "before retrying."
                )
            else:
                details += " No cleanup steps were completed."
        raise RuntimeError(
            details
        ) from error

    return {
        "deleted_user": username,
        "removed_resources": removed,
    }


def understand_request(state: AgentState):

    message_lower = state["message"].strip().lower()
    user_creation = re.match(
        r"(?:(?:please|can\s+you|could\s+you)\s+)*"
        r"(?:add|create)\s+(?:(?:a|an|new)\s+)*(?:iam\s+)?user\b",
        state["message"].strip(),
        re.IGNORECASE
    )
    group_change = (
        "group" in message_lower
        and re.search(r"\b(add|remove|move|attach|detach)\b", message_lower)
    )
    unsupported_phrases = (
        "create user",
        "create iam user",
        "managed policy",
        "group membership",
        "add user to group",
        "remove user from group",
    )

    if user_creation or group_change or any(
        phrase in message_lower for phrase in unsupported_phrases
    ):
        return {
            "intent": None,
            "error": (
                "This agent manages inline policies for existing users and "
                "roles, and can delete IAM users after approval. It cannot "
                "create users or delete roles, manage group membership as a "
                "standalone action, or attach managed policies."
            )
        }

    delete_user_patterns = (
        r"(?:can\s+you\s+|could\s+you\s+|please\s+|can\s+)?"
        r"(?:remove|delete)\s+"
        r"(?P<username>[A-Za-z0-9+=,.@_-]+)\s+(?:iam\s+)?user[.!?]*",
        r"(?:can\s+you\s+|could\s+you\s+|please\s+|can\s+)?"
        r"(?:remove|delete)\s+(?:the\s+)?(?:iam\s+)?user\s+"
        r"(?:called\s+)?(?P<username>[A-Za-z0-9+=,.@_-]+)[.!?]*",
    )
    for pattern in delete_user_patterns:
        match = re.fullmatch(pattern, state["message"].strip(), re.IGNORECASE)
        if match:
            intent = IAMRequest(
                action="DELETE_USER",
                principal_type="USER",
                principal_name=match.group("username"),
                policy_name="",
                policy_document_json=""
            )
            return {
                "intent": intent.model_dump(mode="json"),
                "error": None
            }

    try:

        conversation = state.get("messages", [])
        previous_messages = conversation
        if (
            conversation
            and isinstance(conversation[-1], HumanMessage)
            and conversation[-1].content == state["message"]
        ):
            previous_messages = conversation[:-1]

        result = structured_llm.invoke([
            (
                "system",
                """
                You are an AWS IAM user and inline-policy management assistant.

                Use earlier conversation messages only to resolve references
                in the current request. Do not assume a prior write succeeded
                or was approved; request status and results must be checked
                separately. Require the current user message to request the
                action, and preserve the existing approval requirement.

                Extract the following from the user's request:
                - ADD_PERMISSION, REMOVE_PERMISSION, DELETE_USER,
                  CHECK_PERMISSIONS, LIST_USERS, or LIST_ROLES
                - USER or ROLE; use USER for LIST_USERS and ROLE for LIST_ROLES
                - Existing IAM user/role name, or an empty string for listing
                - Inline policy name, or an empty string when checking/listing
                - policy_document_json: valid JSON text for ADD_PERMISSION,
                  otherwise an empty string

                For ADD_PERMISSION, put the policy document in
                policy_document_json as a JSON-encoded string. It must decode
                to an object with Version "2012-10-17" and a Statement list.
                For LIST_USERS and LIST_ROLES, set principal_name,
                policy_name, and policy_document_json to empty strings.
                For DELETE_USER, use principal_type USER and the named
                existing IAM user; policy_name and policy_document_json
                must be empty. "Remove <name> user" means DELETE_USER,
                not REMOVE_PERMISSION. Do not select DELETE_USER when the
                user asks to add/create a user, remove permissions, or change
                group membership. Adding/creating IAM users is unsupported.
                This destructive operation requires human approval in the UI.
                Do not infer an action that the user did not request.
                Never execute AWS operations.
                If required information is missing, report an error.
                """
            ),
            *previous_messages,
            ("human", state["message"])
        ])
        result = IAMRequest.model_validate(result)

        return {
            "intent": result.model_dump(mode="json"),
            "error": None
        }

    except Exception as e:

        return {
            "intent": None,
            "error": str(e)
        }


def validate_iam(state: AgentState):

    if not state["intent"]:
        return {}

    intent = state["intent"]

    try:
        if intent["action"] in ("LIST_USERS", "LIST_ROLES"):
            return {"validation_error": None}

        if intent["principal_type"] == "USER":
            iam.get_user(UserName=intent["principal_name"])
        else:
            iam.get_role(RoleName=intent["principal_name"])

        if intent["action"] in ("CHECK_PERMISSIONS", "DELETE_USER"):
            return {"validation_error": None}

        policy_exists = inline_policy_exists(
            intent["principal_type"],
            intent["principal_name"],
            intent["policy_name"]
        )

        if intent["action"] == "ADD_PERMISSION" and policy_exists:
            return {
                "validation_error": (
                    f"Inline policy '{intent['policy_name']}' already exists "
                    f"on {intent['principal_type'].lower()} "
                    f"'{intent['principal_name']}'"
                )
            }

        if intent["action"] == "REMOVE_PERMISSION" and not policy_exists:
            return {
                "validation_error": (
                    f"Inline policy '{intent['policy_name']}' does not exist "
                    f"on {intent['principal_type'].lower()} "
                    f"'{intent['principal_name']}'"
                )
            }

        return {
            "validation_error": None
        }

    except ClientError as e:

        return {
            "validation_error": e.response[
                "Error"
            ]["Message"]
        }


def save_request(state: AgentState):

    intent = state["intent"]

    # Even parsing failures are recorded in the audit log.
    if not intent:

        add_audit(
            None,
            "PARSE_FAILED",
            state["requester"],
            {
                "request": state["message"],
                "error": state["error"]
            }
        )

        return {}

    validation_error = state["validation_error"]

    if validation_error:
        status = "REJECTED"
    elif intent["action"] in WRITE_ACTIONS:
        status = "PENDING_APPROVAL"
    elif intent["action"] in READ_ONLY_ACTIONS:
        status = "PENDING_EXECUTION"
    else:
        raise ValueError(f"Unsupported IAM action: {intent['action']}")

    with get_connection() as conn:

        with conn.cursor() as cur:

            cur.execute("""
                INSERT INTO access_requests (
                    requester,
                    raw_request,
                    action,
                    principal_type,
                    principal_name,
                    policy_name,
                    policy_document,
                    status,
                    validation_message
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
            """, (
                state["requester"],
                state["message"],
                intent["action"],
                intent["principal_type"],
                intent["principal_name"],
                intent["policy_name"],
                (
                    Json(json.loads(intent["policy_document_json"]))
                    if intent["action"] == "ADD_PERMISSION"
                    else None
                ),
                status,
                validation_error
            ))

            request_id = cur.fetchone()[0]

            cur.execute("""
                INSERT INTO audit_logs
                (request_id, event_type, actor, details)
                VALUES (%s, %s, %s, %s)
            """, (
                request_id,
                "REQUEST_CREATED",
                state["requester"],
                Json(intent)
            ))

            if validation_error:

                cur.execute("""
                    INSERT INTO audit_logs
                    (request_id, event_type, actor, details)
                    VALUES (%s, %s, %s, %s)
                """, (
                    request_id,
                    "VALIDATION_FAILED",
                    "SYSTEM",
                    Json({"error": validation_error})
                ))

    return {
        "request_id": request_id
    }


def remember_request_context(state: AgentState):

    intent = state.get("intent")
    if not intent:
        message = (
            "The previous request could not be processed: "
            f"{state.get('error') or 'No valid IAM action was identified.'}"
        )
    elif state.get("validation_error"):
        message = (
            f"Request #{state.get('request_id')} was rejected during "
            f"validation: {state['validation_error']}"
        )
    else:
        message = (
            f"Request #{state.get('request_id')} was recorded as "
            f"{intent['action']} for {intent['principal_type'].lower()} "
            f"'{intent['principal_name']}'. Check the request record for its "
            "current status and result; this note does not indicate that a "
            "write operation was approved or completed."
        )

    return {"messages": [AIMessage(content=message)]}


# --------------------------------------------------
# 6. BUILD LANGGRAPH
# --------------------------------------------------

workflow = StateGraph(AgentState)
workflow.add_node("understand", understand_request)
workflow.add_node("validate", validate_iam)
workflow.add_node("save", save_request)
workflow.add_node("remember_context", remember_request_context)
workflow.add_edge(START, "understand")
workflow.add_edge("understand", "validate")
workflow.add_edge("validate", "save")
workflow.add_edge("save", "remember_context")
workflow.add_edge("remember_context", END)
agent = workflow.compile(checkpointer=create_memory_saver())


# --------------------------------------------------
# 7. APPROVAL AND IAM EXECUTION
# --------------------------------------------------

def execute_request(request_id, approver):

    request = get_request(request_id)
    if not request:
        raise ValueError("Request was not found")

    if request["action"] in WRITE_ACTIONS:
        required_status = "PENDING_APPROVAL"
    elif request["action"] in READ_ONLY_ACTIONS:
        required_status = "PENDING_EXECUTION"
    else:
        raise ValueError(f"Unsupported IAM action: {request['action']}")

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE access_requests
                SET status = 'EXECUTING',
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
                AND status = %s
            """, (request_id, required_status))
            claimed = cur.rowcount == 1

    if not claimed:
        raise ValueError("Request is not ready to execute")

    try:
        action = request["action"]
        principal_type = request["principal_type"]
        principal_name = request["principal_name"]
        policy_name = request["policy_name"]
        result = None

        if action == "LIST_USERS":
            paginator = iam.get_paginator("list_users")
            result = [
                {
                    "user_name": user["UserName"],
                    "arn": user["Arn"],
                    "path": user["Path"],
                    "created_at": user["CreateDate"].isoformat()
                }
                for page in paginator.paginate()
                for user in page.get("Users", [])
            ]

        elif action == "LIST_ROLES":
            paginator = iam.get_paginator("list_roles")
            result = [
                {
                    "role_name": role["RoleName"],
                    "arn": role["Arn"],
                    "path": role["Path"],
                    "created_at": role["CreateDate"].isoformat()
                }
                for page in paginator.paginate()
                for role in page.get("Roles", [])
            ]

        elif action == "DELETE_USER":
            result = delete_iam_user(principal_name)

        else:
            if request["principal_type"] == "USER":
                iam.get_user(UserName=principal_name)
            else:
                iam.get_role(RoleName=principal_name)

            if action == "CHECK_PERMISSIONS":
                if principal_type == "USER":
                    paginator = iam.get_paginator("list_user_policies")
                    pages = paginator.paginate(UserName=principal_name)
                    policy_names = [
                        name
                        for page in pages
                        for name in page.get("PolicyNames", [])
                    ]
                    result = {
                        name: iam.get_user_policy(
                            UserName=principal_name,
                            PolicyName=name
                        ).get("PolicyDocument")
                        for name in policy_names
                    }
                else:
                    paginator = iam.get_paginator("list_role_policies")
                    pages = paginator.paginate(RoleName=principal_name)
                    policy_names = [
                        name
                        for page in pages
                        for name in page.get("PolicyNames", [])
                    ]
                    result = {
                        name: iam.get_role_policy(
                            RoleName=principal_name,
                            PolicyName=name
                        ).get("PolicyDocument")
                        for name in policy_names
                    }

            elif action in ("ADD_PERMISSION", "REMOVE_PERMISSION"):
                policy_exists = inline_policy_exists(
                    principal_type,
                    principal_name,
                    policy_name
                )
                if action == "ADD_PERMISSION" and policy_exists:
                    raise ValueError(
                        f"Inline policy '{policy_name}' already exists on "
                        f"{principal_type.lower()} '{principal_name}'"
                    )
                if action == "REMOVE_PERMISSION" and not policy_exists:
                    raise ValueError(
                        f"Inline policy '{policy_name}' does not exist on "
                        f"{principal_type.lower()} '{principal_name}'"
                    )

                if action == "ADD_PERMISSION":
                    policy_document = json.dumps(request["policy_document"])
                    if principal_type == "USER":
                        iam.put_user_policy(
                            UserName=principal_name,
                            PolicyName=policy_name,
                            PolicyDocument=policy_document
                        )
                    else:
                        iam.put_role_policy(
                            RoleName=principal_name,
                            PolicyName=policy_name,
                            PolicyDocument=policy_document
                        )
                    result = {"message": f"Inline policy '{policy_name}' added."}
                else:
                    if principal_type == "USER":
                        iam.delete_user_policy(
                            UserName=principal_name,
                            PolicyName=policy_name
                        )
                    else:
                        iam.delete_role_policy(
                            RoleName=principal_name,
                            PolicyName=policy_name
                        )
                    result = {"message": f"Inline policy '{policy_name}' removed."}
            else:
                raise ValueError(f"Unsupported IAM action: {action}")

        with get_connection() as conn:

            with conn.cursor() as cur:

                cur.execute("""
                    UPDATE access_requests
                    SET status = 'COMPLETED',
                        result = %s,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s
                """, (
                    Json(result) if result is not None else None,
                    request_id
                ))

                cur.execute("""
                    INSERT INTO audit_logs
                    (request_id, event_type, actor, details)
                    VALUES (%s, %s, %s, %s)
                """, (
                    request_id,
                    "IAM_ACTION_SUCCEEDED",
                    approver,
                    Json({
                        "action": request["action"],
                        "principal_type": request["principal_type"],
                        "principal_name": request["principal_name"],
                        "policy_name": request["policy_name"],
                        "result": result
                    })
                ))

        return result

    except Exception as e:

        with get_connection() as conn:

            with conn.cursor() as cur:

                cur.execute("""
                    UPDATE access_requests
                    SET status = 'FAILED',
                        validation_message = %s,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s
                """, (str(e), request_id))

                cur.execute("""
                    INSERT INTO audit_logs
                    (request_id, event_type, actor, details)
                    VALUES (%s, %s, %s, %s)
                """, (
                    request_id,
                    "IAM_ACTION_FAILED",
                    approver,
                    Json({"error": str(e)})
                ))

        raise


def reject_request(request_id, approver):

    with get_connection() as conn:

        with conn.cursor() as cur:

            cur.execute("""
                UPDATE access_requests
                SET status = 'REJECTED',
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
                AND status = 'PENDING_APPROVAL'
            """, (request_id,))

            if cur.rowcount == 1:

                cur.execute("""
                    INSERT INTO audit_logs
                    (request_id, event_type, actor, details)
                    VALUES (%s, %s, %s, %s)
                """, (
                    request_id,
                    "APPROVAL_REJECTED",
                    approver,
                    Json({"reason": "Rejected by approver"})
                ))


# --------------------------------------------------
# 8. STREAMLIT UI
# --------------------------------------------------

st.set_page_config(
    page_title="AWS IAM Agent",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 AWS IAM Access Management Agent")

initialize_database_once()

requester = st.sidebar.text_input(
    "Requester / Approver",
    value="demo-admin"
)

if (
    "conversation_thread_id" not in st.session_state
    or st.session_state.get("conversation_requester") != requester
):
    previous_thread_id = st.session_state.get("conversation_thread_id")
    if previous_thread_id:
        create_memory_saver().delete_thread(previous_thread_id)
    st.session_state.conversation_thread_id = str(uuid4())
    st.session_state.conversation_requester = requester

if st.sidebar.button("Clear conversation memory"):
    create_memory_saver().delete_thread(
        st.session_state.conversation_thread_id
    )
    st.session_state.conversation_thread_id = str(uuid4())

st.sidebar.caption(
    "Conversation context is kept in memory for this session only; "
    "it is not saved to PostgreSQL."
)

st.sidebar.info(
    "Manage inline policies; delete IAM users only with approval"
)

if "current_request_id" not in st.session_state:
    st.session_state.current_request_id = None


# Chat interface

user_message = st.chat_input(
    "List users, check/add/remove inline policies, or delete an IAM user"
)

if user_message:

    st.session_state.current_request_id = None
    st.chat_message("user").write(user_message)

    with st.spinner("IAM Agent is processing..."):

        try:
            result = agent.invoke({
                "message": user_message,
                "requester": requester,
                "intent": None,
                "validation_error": None,
                "error": None,
                "request_id": None,
                "messages": [HumanMessage(content=user_message)]
            }, config={
                "configurable": {
                    "thread_id": st.session_state.conversation_thread_id
                }
            })
        except Exception as error:
            st.error(f"Request processing failed: {error}")
        else:
            if result.get("error") and not result.get("request_id"):
                st.error("Could not understand the request.")
                st.write(result["error"])
            elif result.get("request_id"):
                st.session_state.current_request_id = result["request_id"]
                request = get_request(result["request_id"])
                if request and request["status"] == "PENDING_EXECUTION":
                    try:
                        execute_request(result["request_id"], requester)
                    except Exception as error:
                        st.error(f"Read-only request failed: {error}")


# Show current request

request_id = st.session_state.current_request_id
request = None

if request_id:

    request = get_request(request_id)

    if request:

        st.subheader(f"Request #{request_id}")

        st.write("**Principal Type:**", request["principal_type"])
        st.write("**Principal Name:**", request["principal_name"])
        st.write("**Policy Name:**", request["policy_name"])
        st.write("**Action:**", request["action"])
        st.write("**Status:**", request["status"])

        deletion_confirmed = True
        if (
            request["action"] == "DELETE_USER"
            and request["status"] == "PENDING_APPROVAL"
        ):
            st.error(
                f"Deleting IAM user '{request['principal_name']}' is permanent. "
                "The operation removes its credentials, inline policies, "
                "managed-policy attachments, group memberships, MFA devices, "
                "login profile, and permissions boundary."
            )
            deletion_confirmed = st.checkbox(
                "I understand this permanently deletes the IAM user.",
                key=f"confirm-delete-user-{request_id}"
            )

        if request["action"] == "ADD_PERMISSION":
            st.write("**Policy to add:**")
            st.json(request["policy_document"])

        if request["validation_message"]:
            st.error(request["validation_message"])

        if request["status"] == "COMPLETED" and request["result"] is not None:
            st.subheader("Result")
            if request["action"] in ("LIST_USERS", "LIST_ROLES"):
                if request["result"]:
                    st.dataframe(request["result"], width="stretch")
                else:
                    st.info("No matching IAM principals were found.")
            elif request["action"] == "CHECK_PERMISSIONS" and not request["result"]:
                st.info("No inline policies were found for this principal.")
            else:
                st.json(request["result"])

        if request["status"] == "PENDING_APPROVAL":

            col1, col2 = st.columns(2)

            with col1:

                if st.button(
                    (
                        "Permanently Delete IAM User"
                        if request["action"] == "DELETE_USER"
                        else "Approve & Execute"
                    ),
                    type="primary",
                    width="stretch",
                    disabled=not deletion_confirmed
                ):

                    try:

                        execute_request(request_id, requester)
                        st.rerun()

                    except Exception as error:
                        st.session_state.operation_error = str(error)
                        st.rerun()

            with col2:

                if st.button(
                    "Reject Request",
                    width="stretch"
                ):

                    reject_request(
                        request_id,
                        requester
                    )

                    st.rerun()

if "operation_error" in st.session_state:
    operation_error = st.session_state.pop("operation_error")
    if not request or request["validation_message"] != operation_error:
        st.error(operation_error)


