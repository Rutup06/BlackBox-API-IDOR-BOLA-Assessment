"""Target validation (SSRF/local-lab guardrails) and API endpoint management."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import socket
from typing import Any
from urllib.parse import urlparse, urlunparse

from sqlalchemy import or_

from database.models import Endpoint, Target, db

ALLOWED_HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
ALLOWED_CATEGORIES = (
    "General",
    "Authentication",
    "User Profile",
    "Orders & Billing",
    "Documents & Files",
    "Admin & Settings",
)
ALLOWED_ACCESS_POLICIES = ("owner_only", "authenticated", "public")
ALLOWED_ENVIRONMENTS = ("localhost", "private_lab", "staging_authorized")


class ValidationError(ValueError):
    """Raised when target, endpoint, or import input fails security validation."""


def _is_permitted_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_private_lab: bool) -> bool:
    """Allow only loopback and (optionally) non-link-local RFC1918/ULA private addresses."""
    if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved:
        return False
    if ip_obj.is_loopback:
        return True
    if allow_private_lab and ip_obj.is_private:
        return True
    return False


def _validate_lab_host(hostname: str, allow_private_lab: bool = True) -> None:
    """Ensure hostname resolves exclusively to localhost or permitted private lab IPs."""
    host = hostname.strip().lower().rstrip(".")
    if not host:
        raise ValidationError("Target URL must include a valid hostname.")

    if host == "localhost" or host.endswith(".localhost"):
        return

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not _is_permitted_ip(ip_obj, allow_private_lab):
            raise ValidationError(
                "Target IP is blocked by safe-scope policy. Only localhost and private lab "
                "IPs (excluding link-local/metadata 169.254.0.0/16) are permitted."
            )
        return

    try:
        addr_info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValidationError(
            f"Hostname '{hostname}' could not be resolved to an authorized local or private lab address."
        ) from exc

    resolved_ips = {item[4][0].split("%")[0] for item in addr_info if item[4]}
    if not resolved_ips:
        raise ValidationError(f"Hostname '{hostname}' did not resolve to any IP address.")

    for raw_ip in resolved_ips:
        try:
            resolved = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValidationError(f"Invalid resolved IP address for '{hostname}'.") from exc
        if not _is_permitted_ip(resolved, allow_private_lab):
            raise ValidationError(
                f"Hostname '{hostname}' resolves to a non-private or restricted address ({raw_ip}). "
                "Arbitrary internet targets are blocked."
            )


def validate_target_url(raw_url: str, allow_private_lab: bool = True) -> str:
    """Validate URL syntax, scheme, credentials, port, and SSRF/local-lab restrictions."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValidationError("URL is required.")

    cleaned = raw_url.strip()
    parsed = urlparse(cleaned)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValidationError("Only http:// and https:// URLs are supported.")

    if parsed.username or parsed.password:
        raise ValidationError("Embedded credentials in URLs are not permitted.")

    if not parsed.hostname:
        raise ValidationError("URL must contain a valid hostname or IP address.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError("URL contains an invalid port number.") from exc

    if port is not None and not (1 <= port <= 65535):
        raise ValidationError("Port must be between 1 and 65535.")

    _validate_lab_host(parsed.hostname, allow_private_lab=allow_private_lab)

    normalized_path = parsed.path.rstrip("/") if parsed.path == "/" else parsed.path.rstrip("/")
    normalized = urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            normalized_path,
            "",
            parsed.query,
            "",
        )
    )
    return normalized


def validate_endpoint_url(
    raw_url: str,
    target_base_url: str,
    allow_private_lab: bool = True,
) -> str:
    """Validate an endpoint URL (relative path or matching-origin full URL)."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValidationError("Endpoint URL or path is required.")

    cleaned = raw_url.strip()
    base_parsed = urlparse(validate_target_url(target_base_url, allow_private_lab=allow_private_lab))

    if cleaned.startswith("/"):
        joined = f"{base_parsed.scheme}://{base_parsed.netloc}{cleaned}"
        return validate_target_url(joined, allow_private_lab=allow_private_lab)

    normalized_ep = validate_target_url(cleaned, allow_private_lab=allow_private_lab)
    ep_parsed = urlparse(normalized_ep)
    if (ep_parsed.scheme, ep_parsed.netloc) != (base_parsed.scheme, base_parsed.netloc):
        raise ValidationError(
            "Endpoint URL origin must match the selected target's API base URL "
            f"({base_parsed.scheme}://{base_parsed.netloc})."
        )
    return normalized_ep


def parse_json_mapping(raw_text: str | dict | None, field_name: str) -> str:
    """Validate a JSON object string or dict and return normalized JSON string."""
    if raw_text is None:
        return "{}"
    if isinstance(raw_text, dict):
        return json.dumps({str(k): v for k, v in raw_text.items()})

    stripped = raw_text.strip()
    if not stripped:
        return "{}"
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"{field_name} must be valid JSON.") from exc

    if not isinstance(parsed, dict):
        raise ValidationError(f"{field_name} must be a JSON object (e.g., {{\"key\": \"value\"}}).")
    return json.dumps({str(k): v for k, v in parsed.items()})


def parse_test_ids(raw_ids: str | list[Any] | None, max_ids: int = 10) -> str:
    """Parse and cap configured object IDs to enforce safe testing limits."""
    if raw_ids is None:
        return ""
    if isinstance(raw_ids, list):
        tokens = [str(item).strip() for item in raw_ids if str(item).strip()]
    else:
        tokens = [part.strip() for part in str(raw_ids).split(",") if part.strip()]

    unique_tokens: list[str] = []
    seen = set()
    for token in tokens:
        if len(token) > 64:
            raise ValidationError("Each test ID must be 64 characters or fewer.")
        if token not in seen:
            seen.add(token)
            unique_tokens.append(token)

    if len(unique_tokens) > max_ids:
        raise ValidationError(
            f"Safe testing policy limits test IDs to {max_ids} per endpoint/run (received {len(unique_tokens)})."
        )
    return ",".join(unique_tokens)


# --- Target CRUD ---

def list_targets() -> list[Target]:
    """Return all configured targets ordered newest first."""
    return Target.query.order_by(Target.created_at.desc()).all()


def create_target(
    *,
    name: str,
    base_url: str,
    app_url: str = "",
    timeout_seconds: int = 10,
    environment_type: str = "localhost",
    authorized_scope_notes: str = "",
    authorization_confirmed: bool = False,
    allow_private_lab: bool = True,
) -> Target:
    """Validate and persist a new target configuration."""
    clean_name = (name or "").strip()
    if not clean_name:
        raise ValidationError("Target name is required.")
    if len(clean_name) > 120:
        raise ValidationError("Target name must be 120 characters or fewer.")

    normalized_base = validate_target_url(base_url, allow_private_lab=allow_private_lab)
    normalized_app = (
        validate_target_url(app_url, allow_private_lab=allow_private_lab)
        if app_url and app_url.strip()
        else None
    )

    try:
        timeout = int(timeout_seconds)
    except (TypeError, ValueError) as exc:
        raise ValidationError("Timeout must be an integer between 1 and 30 seconds.") from exc
    if not (1 <= timeout <= 30):
        raise ValidationError("Timeout must be between 1 and 30 seconds.")

    env_clean = environment_type if environment_type in ALLOWED_ENVIRONMENTS else "localhost"

    target = Target(
        name=clean_name,
        app_url=normalized_app,
        base_url=normalized_base,
        timeout_seconds=timeout,
        environment_type=env_clean,
        authorized_scope_notes=(authorized_scope_notes or "").strip() or None,
        authorization_confirmed=bool(authorization_confirmed),
    )
    db.session.add(target)
    db.session.commit()
    return target


def update_target(
    target_id: int,
    *,
    name: str,
    base_url: str,
    app_url: str = "",
    timeout_seconds: int = 10,
    environment_type: str = "localhost",
    authorized_scope_notes: str = "",
    authorization_confirmed: bool = False,
    allow_private_lab: bool = True,
) -> Target:
    """Update an existing target configuration with full validation."""
    target = db.session.get(Target, target_id)
    if target is None:
        raise ValidationError("Target not found.")

    clean_name = (name or "").strip()
    if not clean_name:
        raise ValidationError("Target name is required.")

    normalized_base = validate_target_url(base_url, allow_private_lab=allow_private_lab)
    normalized_app = (
        validate_target_url(app_url, allow_private_lab=allow_private_lab)
        if app_url and app_url.strip()
        else None
    )

    try:
        timeout = int(timeout_seconds)
    except (TypeError, ValueError) as exc:
        raise ValidationError("Timeout must be an integer between 1 and 30 seconds.") from exc
    if not (1 <= timeout <= 30):
        raise ValidationError("Timeout must be between 1 and 30 seconds.")

    target.name = clean_name
    target.app_url = normalized_app
    target.base_url = normalized_base
    target.timeout_seconds = timeout
    target.environment_type = (
        environment_type if environment_type in ALLOWED_ENVIRONMENTS else target.environment_type
    )
    target.authorized_scope_notes = (authorized_scope_notes or "").strip() or None
    target.authorization_confirmed = bool(authorization_confirmed)
    db.session.commit()
    return target


def delete_target(target_id: int) -> bool:
    """Delete a target and its associated records."""
    target = db.session.get(Target, target_id)
    if target is None:
        return False
    db.session.delete(target)
    db.session.commit()
    return True


# --- Endpoint CRUD & Search ---

def search_endpoints(
    *,
    query: str = "",
    target_id: int | None = None,
    http_method: str = "",
) -> list[Endpoint]:
    """Return endpoints filtered by search text, target, and HTTP method."""
    q = Endpoint.query
    if target_id:
        q = q.filter(Endpoint.target_id == target_id)
    if http_method and http_method.upper() in ALLOWED_HTTP_METHODS:
        q = q.filter(Endpoint.http_method == http_method.upper())
    if query and query.strip():
        pattern = f"%{query.strip()}%"
        q = q.filter(
            or_(
                Endpoint.endpoint_url.ilike(pattern),
                Endpoint.parameter_name.ilike(pattern),
                Endpoint.description.ilike(pattern),
                Endpoint.category.ilike(pattern),
            )
        )
    return q.order_by(Endpoint.created_at.desc()).all()


def create_endpoint(
    *,
    target_id: int,
    endpoint_url: str,
    http_method: str = "GET",
    parameter_name: str = "",
    query_params: str | dict | None = None,
    path_params: str | dict | None = None,
    headers: str | dict | None = None,
    request_body: str | None = None,
    category: str = "General",
    description: str = "",
    test_ids: str | list[Any] | None = None,
    access_policy: str = "owner_only",
    max_test_ids: int = 10,
    allow_private_lab: bool = True,
) -> Endpoint:
    """Validate and store an API endpoint definition."""
    target = db.session.get(Target, target_id)
    if target is None:
        raise ValidationError("Selected target does not exist.")

    method = (http_method or "GET").strip().upper()
    if method not in ALLOWED_HTTP_METHODS:
        raise ValidationError(f"Unsupported HTTP method '{method}'.")

    normalized_url = validate_endpoint_url(
        endpoint_url, target.base_url, allow_private_lab=allow_private_lab
    )
    query_json = parse_json_mapping(query_params, "Query parameters")
    path_json = parse_json_mapping(path_params, "Path parameters")
    headers_json = parse_json_mapping(headers, "Request headers")
    ids_csv = parse_test_ids(test_ids, max_ids=max_test_ids)

    body_clean = (request_body or "").strip() or None
    if body_clean:
        try:
            json.loads(body_clean)
        except json.JSONDecodeError as exc:
            raise ValidationError("Request body must be valid JSON when provided.") from exc

    policy = access_policy if access_policy in ALLOWED_ACCESS_POLICIES else "owner_only"
    clean_category = (category or "General").strip()[:80] or "General"

    endpoint = Endpoint(
        target_id=target.id,
        endpoint_url=normalized_url,
        http_method=method,
        parameter_name=(parameter_name or "").strip()[:120] or None,
        query_params_json=query_json,
        path_params_json=path_json,
        headers_json=headers_json,
        request_body=body_clean,
        category=clean_category,
        description=(description or "").strip() or None,
        test_ids_csv=ids_csv or None,
        access_policy=policy,
    )
    db.session.add(endpoint)
    db.session.commit()
    return endpoint


def update_endpoint(
    endpoint_id: int,
    *,
    target_id: int,
    endpoint_url: str,
    http_method: str = "GET",
    parameter_name: str = "",
    query_params: str | dict | None = None,
    path_params: str | dict | None = None,
    headers: str | dict | None = None,
    request_body: str | None = None,
    category: str = "General",
    description: str = "",
    test_ids: str | list[Any] | None = None,
    access_policy: str = "owner_only",
    max_test_ids: int = 10,
    allow_private_lab: bool = True,
) -> Endpoint:
    """Validate and update an existing API endpoint."""
    endpoint = db.session.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise ValidationError("Endpoint not found.")

    target = db.session.get(Target, target_id)
    if target is None:
        raise ValidationError("Selected target does not exist.")

    method = (http_method or "GET").strip().upper()
    if method not in ALLOWED_HTTP_METHODS:
        raise ValidationError(f"Unsupported HTTP method '{method}'.")

    normalized_url = validate_endpoint_url(
        endpoint_url, target.base_url, allow_private_lab=allow_private_lab
    )
    query_json = parse_json_mapping(query_params, "Query parameters")
    path_json = parse_json_mapping(path_params, "Path parameters")
    headers_json = parse_json_mapping(headers, "Request headers")
    ids_csv = parse_test_ids(test_ids, max_ids=max_test_ids)

    body_clean = (request_body or "").strip() or None
    if body_clean:
        try:
            json.loads(body_clean)
        except json.JSONDecodeError as exc:
            raise ValidationError("Request body must be valid JSON when provided.") from exc

    endpoint.target_id = target.id
    endpoint.endpoint_url = normalized_url
    endpoint.http_method = method
    endpoint.parameter_name = (parameter_name or "").strip()[:120] or None
    endpoint.query_params_json = query_json
    endpoint.path_params_json = path_json
    endpoint.headers_json = headers_json
    endpoint.request_body = body_clean
    endpoint.category = (category or "General").strip()[:80] or "General"
    endpoint.description = (description or "").strip() or None
    endpoint.test_ids_csv = ids_csv or None
    endpoint.access_policy = (
        access_policy if access_policy in ALLOWED_ACCESS_POLICIES else endpoint.access_policy
    )
    db.session.commit()
    return endpoint


def delete_endpoint(endpoint_id: int) -> bool:
    """Delete an endpoint and associated runs/findings."""
    endpoint = db.session.get(Endpoint, endpoint_id)
    if endpoint is None:
        return False
    db.session.delete(endpoint)
    db.session.commit()
    return True


# --- JSON / CSV Import ---

def import_endpoints_from_content(
    *,
    target_id: int,
    filename: str,
    raw_content: str,
    max_test_ids: int = 10,
    allow_private_lab: bool = True,
) -> dict[str, Any]:
    """Import endpoint definitions from a JSON array/object or CSV string."""
    target = db.session.get(Target, target_id)
    if target is None:
        raise ValidationError("Selected target does not exist.")

    lower_name = (filename or "").lower()
    records: list[dict[str, Any]] = []

    if lower_name.endswith(".json"):
        try:
            parsed = json.loads(raw_content)
        except json.JSONDecodeError as exc:
            raise ValidationError("Uploaded JSON file is malformed.") from exc
        if isinstance(parsed, dict) and isinstance(parsed.get("endpoints"), list):
            records = parsed["endpoints"]
        elif isinstance(parsed, list):
            records = parsed
        else:
            raise ValidationError("JSON file must be an array of endpoints or {\"endpoints\": [...]}.")
    elif lower_name.endswith(".csv"):
        reader = csv.DictReader(io.StringIO(raw_content))
        if not reader.fieldnames:
            raise ValidationError("CSV file is empty or missing a header row.")
        records = list(reader)
    else:
        raise ValidationError("Only .json and .csv endpoint definition files are supported.")

    if len(records) > 100:
        raise ValidationError("Import limit exceeded: maximum 100 endpoints per import file.")

    imported = 0
    errors: list[str] = []

    for idx, row in enumerate(records, start=1):
        if not isinstance(row, dict):
            errors.append(f"Row {idx}: expected an object/row mapping.")
            continue
        ep_url = row.get("endpoint_url") or row.get("url") or ""
        try:
            create_endpoint(
                target_id=target.id,
                endpoint_url=str(ep_url),
                http_method=str(row.get("http_method") or row.get("method") or "GET"),
                parameter_name=str(row.get("parameter_name") or row.get("parameter") or ""),
                query_params=row.get("query_params"),
                path_params=row.get("path_params"),
                headers=row.get("headers"),
                request_body=row.get("request_body"),
                category=str(row.get("category") or "General"),
                description=str(row.get("description") or ""),
                test_ids=row.get("test_ids") or row.get("test_ids_csv"),
                access_policy=str(row.get("access_policy") or "owner_only"),
                max_test_ids=max_test_ids,
                allow_private_lab=allow_private_lab,
            )
            imported += 1
        except ValidationError as exc:
            errors.append(f"Row {idx}: {exc}")

    return {"imported": imported, "errors": errors}
