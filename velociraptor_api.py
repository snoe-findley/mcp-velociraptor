import yaml, grpc, json, re
from pyvelociraptor import api_pb2, api_pb2_grpc

stub = None

# Default gRPC query timeout in seconds (10 minutes)
GRPC_TIMEOUT = 600


def sanitize_vql_string(value: str) -> str:
    """Escape single quotes in user-supplied values to prevent VQL injection."""
    if value is None:
        return ""
    return str(value).replace("'", "\\'")


def sanitize_vql_fields(fields: str) -> str:
    """Validate a VQL SELECT fields clause to prevent injection.
    Only allows alphanumeric characters, dots, commas, underscores, spaces, and *.
    Returns '*' if the input contains potentially dangerous characters.
    """
    if fields is None or fields.strip() == "":
        return "*"
    if re.match(r'^[\w\s,.*]+$', fields):
        return fields
    return "*"


def build_vql_params(**kwargs) -> str:
    """Build a sanitized VQL parameter string from key-value pairs.
    Escapes single quotes in all values to prevent VQL injection.

    Usage:
        build_vql_params(ProcessRegex='.', PidRegex='.')
        # Returns: "ProcessRegex='.',PidRegex='.'"
    """
    parts = []
    for key, value in kwargs.items():
        safe_value = sanitize_vql_string(str(value))
        parts.append(f"{key}='{safe_value}'")
    return ",".join(parts)


def init_stub(config_path):
    global stub
    with open(config_path) as f:
        config = yaml.safe_load(f)
    creds = grpc.ssl_channel_credentials(
        root_certificates=config["ca_certificate"].encode("utf-8"),
        private_key=config["client_private_key"].encode("utf-8"),
        certificate_chain=config["client_cert"].encode("utf-8")
    )
    channel_opts = (('grpc.ssl_target_name_override', "VelociraptorServer"),)
    channel = grpc.secure_channel(config["api_connection_string"], creds, options=channel_opts)
    stub = api_pb2_grpc.APIStub(channel)


def run_vql_query(vql: str):
    if stub is None:
        raise RuntimeError("Stub not initialized. Call init_stub() first.")
    request = api_pb2.VQLCollectorArgs(Query=[api_pb2.VQLRequest(VQL=vql)])
    results = []

    for resp in stub.Query(request, timeout=GRPC_TIMEOUT):
        if hasattr(resp, "error") and resp.error:
            raise RuntimeError(f"Velociraptor API error: {resp.error}")
        if hasattr(resp, "Response") and resp.Response:
            results.extend(json.loads(resp.Response))
    return results


def find_client_info(hostname: str) -> dict:
    safe_hostname = sanitize_vql_string(hostname)
    vql = (
        f"SELECT client_id,"
        "timestamp(epoch=first_seen_at) as FirstSeen,"
        "timestamp(epoch=last_seen_at) as LastSeen,"
        "os_info.hostname as Hostname,"
        "os_info.fqdn as Fqdn,"
        "os_info.system as OSType,"
        "os_info.release as OS,"
        "os_info.machine as Machine,"
        "agent_information.version as AgentVersion "
        f"FROM clients() WHERE os_info.hostname =~ '^{safe_hostname}$' OR os_info.fqdn =~ '^{safe_hostname}$' ORDER BY LastSeen DESC LIMIT 1"
        )

    result = run_vql_query(vql)
    if not result:
        return None
    return result[0]


def realtime_collection(client_id: str, artifact: str, parameters: str = "", fields: str = "*", result_scope: str = "", limit: int = 500) -> str:
    safe_client = sanitize_vql_string(client_id)
    safe_artifact = sanitize_vql_string(artifact)
    safe_fields = sanitize_vql_fields(fields)
    safe_limit = int(limit)
    
    # Check if we should run in async mode (fire and forget)
    import os
    async_mode = os.environ.get("VELOCIRAPTOR_ASYNC_COLLECTIONS", "false").lower() == "true"

    if async_mode:
        vql = (
            f"LET collection <= collect_client(urgent='TRUE', client_id='{safe_client}', artifacts='{safe_artifact}', env=dict({parameters})) "
            f"SELECT collection.flow_id AS flow_id, collection.request.client_id AS client_id, '{safe_artifact}' AS artifact FROM collection"
        )
    else:
        # parameters are already constructed internally, result_scope is internal
        vql = (
            f"LET collection <= collect_client(urgent='TRUE',client_id='{safe_client}', artifacts='{safe_artifact}', env=dict({parameters})) "
            f"LET get_monitoring = SELECT * FROM watch_monitoring(artifact='System.Flow.Completion') WHERE FlowId = collection.flow_id LIMIT 1 "
            f"LET get_results = SELECT * FROM source(client_id=collection.request.client_id, flow_id=collection.flow_id,artifact='{safe_artifact}{result_scope}') "
            f"SELECT {safe_fields} FROM foreach(row= get_monitoring ,query= get_results) LIMIT {safe_limit}"
        )

    try:
        results = run_vql_query(vql)
        if async_mode:
            return f"COLLECTION_STARTED: {json.dumps(results[0] if results else {})}. Please use get_collection_results with this flow_id in a few moments."
    except Exception as e:
        return f"Error starting collection: {e}"

    return str(results)

def start_collection(client_id: str, artifact: str, parameters: str = "" ) -> str:
    safe_client = sanitize_vql_string(client_id)
    safe_artifact = sanitize_vql_string(artifact)
    vql = (
        f"LET collection <= collect_client(urgent='TRUE',client_id='{safe_client}', artifacts='{safe_artifact}', env=dict({parameters})) "
        f" SELECT flow_id,request.artifacts as artifacts,request.specs[0] as specs FROM foreach(row= collection) "
        )

    try:
        results = run_vql_query(vql)
        return results
    except Exception as e:
        return f"Error starting collection: {e}"


def get_flow_status(client_id: str, flow_id: str, artifact: str) -> str:
    """Check flow completion using the flows() VQL plugin state field."""
    safe_client = sanitize_vql_string(client_id)
    safe_flow = sanitize_vql_string(flow_id)
    vql = (
        f"SELECT state FROM flows(client_id='{safe_client}', flow_id='{safe_flow}') LIMIT 1"
    )

    try:
        results = run_vql_query(vql)
    except Exception as e:
        return f"Error checking flow status: {e}"

    if results and isinstance(results, list) and len(results) > 0:
        state = results[0].get("state", "")
        # Velociraptor uses state "FINISHED" for completed flows
        if state == "FINISHED":
            return "FINISHED"

    return "RUNNING"


def get_flow_results(client_id: str, flow_id: str, artifact: str, fields: str = "*", limit: int = 500 ) -> str:
    safe_client = sanitize_vql_string(client_id)
    safe_flow = sanitize_vql_string(flow_id)
    safe_artifact = sanitize_vql_string(artifact)
    safe_fields = sanitize_vql_fields(fields)
    safe_limit = int(limit)
    vql = (
        f"SELECT {safe_fields} FROM source(client_id='{safe_client}', flow_id='{safe_flow}',artifact='{safe_artifact}') LIMIT {safe_limit}"
    )

    try:
        results = run_vql_query(vql)
        return results
    except Exception as e:
        return f"Error getting flow results: {e}"


def list_all_clients(search: str = ".", os_filter: str = ".", limit: int = 100) -> list:
    """List all clients (endpoints) registered with the Velociraptor server."""
    safe_search = sanitize_vql_string(search)
    safe_os = sanitize_vql_string(os_filter)
    safe_limit = int(limit)
    vql = (
        f"SELECT client_id,"
        "timestamp(epoch=first_seen_at) as FirstSeen,"
        "timestamp(epoch=last_seen_at) as LastSeen,"
        "os_info.hostname as Hostname,"
        "os_info.fqdn as Fqdn,"
        "os_info.system as OSType,"
        "os_info.release as OS,"
        "os_info.machine as Machine,"
        "agent_information.version as AgentVersion,"
        "last_ip as LastIP "
        f"FROM clients() "
        f"WHERE (os_info.hostname =~ '{safe_search}' OR os_info.fqdn =~ '{safe_search}' OR client_id =~ '{safe_search}') "
        f"AND os_info.system =~ '{safe_os}' "
        f"ORDER BY LastSeen DESC LIMIT {safe_limit}"
    )

    try:
        return run_vql_query(vql)
    except Exception as e:
        return [{"error": f"Failed to list clients: {str(e)}"}]


def start_hunt(artifact: str, parameters: str = "", description: str = "", os_filter: str = "") -> dict:
    """Start a hunt (artifact collection across multiple endpoints)."""
    safe_artifact = sanitize_vql_string(artifact)
    safe_desc = sanitize_vql_string(description) if description else f"MCP Hunt: {safe_artifact}"
    safe_os = sanitize_vql_string(os_filter)

    os_condition = ""
    if os_filter:
        os_condition = f", os_name='{safe_os}'"

    vql = (
        f"LET h <= hunt(description='{safe_desc}', "
        f"artifacts='{safe_artifact}', "
        f"env=dict({parameters})"
        f"{os_condition}) "
        f"SELECT h.hunt_id AS hunt_id, h.hunt_description AS description, "
        f"h.artifacts AS artifacts, h.state AS state "
        f"FROM foreach(row=h)"
    )

    try:
        results = run_vql_query(vql)
        if results:
            return results[0]
        return {"error": "Hunt started but no metadata returned"}
    except Exception as e:
        return {"error": f"Failed to start hunt: {str(e)}"}


def get_hunt_results(hunt_id: str, artifact: str, fields: str = "*", limit: int = 500) -> list:
    """Retrieve results from a completed hunt."""
    safe_hunt = sanitize_vql_string(hunt_id)
    safe_artifact = sanitize_vql_string(artifact)
    safe_limit = int(limit)
    vql = (
        f"SELECT {fields} FROM hunt_results(hunt_id='{safe_hunt}', artifact='{safe_artifact}') "
        f"LIMIT {safe_limit}"
    )

    try:
        return run_vql_query(vql)
    except Exception as e:
        return [{"error": f"Failed to get hunt results: {str(e)}"}]


def quarantine_client(client_id: str) -> dict:
    """Quarantine (network-isolate) a client using the remediation artifact."""
    safe_client = sanitize_vql_string(client_id)
    import os
    async_mode = os.environ.get("VELOCIRAPTOR_ASYNC_COLLECTIONS", "false").lower() == "true"

    vql_base = (
        f"LET q <= collect_client(urgent='TRUE', client_id='{safe_client}', "
        f"artifacts='Windows.Remediation.Quarantine', "
        f"env=dict(MessageBox='Host quarantined by MCP automation.')) "
    )

    if async_mode:
        vql = vql_base + "SELECT q.flow_id AS flow_id, q.request.client_id AS client_id FROM q"
    else:
        vql = (
            vql_base +
            "LET wait = SELECT * FROM watch_monitoring(artifact='System.Flow.Completion') "
            "WHERE FlowId = q.flow_id LIMIT 1 "
            "SELECT q.flow_id AS flow_id, q.request.client_id AS client_id "
            "FROM foreach(row=wait)"
        )

    try:
        results = run_vql_query(vql)
        status = "started" if async_mode else "quarantined"
        return {"status": status, "client_id": client_id, "result": results}
    except Exception as e:
        return {"error": f"Failed to quarantine client: {str(e)}"}


def unquarantine_client(client_id: str) -> dict:
    """Remove quarantine from a client using the remediation artifact."""
    safe_client = sanitize_vql_string(client_id)
    import os
    async_mode = os.environ.get("VELOCIRAPTOR_ASYNC_COLLECTIONS", "false").lower() == "true"

    vql_base = (
        f"LET q <= collect_client(urgent='TRUE', client_id='{safe_client}', "
        f"artifacts='Windows.Remediation.Quarantine', "
        f"env=dict(RemovePolicy='Y')) "
    )

    if async_mode:
        vql = vql_base + "SELECT q.flow_id AS flow_id, q.request.client_id AS client_id FROM q"
    else:
        vql = (
            vql_base +
            "LET wait = SELECT * FROM watch_monitoring(artifact='System.Flow.Completion') "
            "WHERE FlowId = q.flow_id LIMIT 1 "
            "SELECT q.flow_id AS flow_id, q.request.client_id AS client_id "
            "FROM foreach(row=wait)"
        )

    try:
        results = run_vql_query(vql)
        status = "started" if async_mode else "unquarantined"
        return {"status": status, "client_id": client_id, "result": results}
    except Exception as e:
        return {"error": f"Failed to unquarantine client: {str(e)}"}


def kill_remote_process(client_id: str, pid: int) -> str:
    """Kill a process on a remote endpoint by PID."""
    safe_client = sanitize_vql_string(client_id)
    safe_pid = int(pid)
    import os
    async_mode = os.environ.get("VELOCIRAPTOR_ASYNC_COLLECTIONS", "false").lower() == "true"

    vql_base = (
        f"LET kill <= collect_client(urgent='TRUE', client_id='{safe_client}', "
        f"artifacts='Generic.Utils.KillProcess', "
        f"env=dict(Pid='{safe_pid}')) "
    )

    if async_mode:
        vql = vql_base + "SELECT kill.flow_id AS flow_id FROM kill"
    else:
        vql = (
            vql_base +
            "LET wait = SELECT * FROM watch_monitoring(artifact='System.Flow.Completion') "
            "WHERE FlowId = kill.flow_id LIMIT 1 "
            "SELECT * FROM foreach(row=wait, query={SELECT * FROM source("
            "client_id=kill.request.client_id, flow_id=kill.flow_id, "
            "artifact='Generic.Utils.KillProcess')})"
        )

    try:
        results = run_vql_query(vql)
        if async_mode:
            return f"KILL_STARTED: {json.dumps(results[0] if results else {})}. Please check flow status."
        return str(results)
    except Exception as e:
        return f"Error killing process: {e}"


def collect_remote_file(client_id: str, path: str) -> str:
    """Collect (download) a specific file from an endpoint."""
    safe_client = sanitize_vql_string(client_id)
    safe_path = sanitize_vql_string(path)
    import os
    async_mode = os.environ.get("VELOCIRAPTOR_ASYNC_COLLECTIONS", "false").lower() == "true"

    vql_base = (
        f"LET collection <= collect_client(urgent='TRUE', client_id='{safe_client}', "
        f"artifacts='Generic.Collectors.File', "
        f"env=dict(collectionSpec='[{{\"glob\": \"{safe_path}\"}}]')) "
    )

    if async_mode:
        vql = vql_base + "SELECT collection.flow_id AS flow_id FROM collection"
    else:
        vql = (
            vql_base +
            "LET wait = SELECT * FROM watch_monitoring(artifact='System.Flow.Completion') "
            "WHERE FlowId = collection.flow_id LIMIT 1 "
            "SELECT collection.flow_id AS flow_id, "
            "collection.request.client_id AS client_id, "
            "collection.request.artifacts AS artifacts "
            "FROM foreach(row=wait)"
        )

    try:
        results = run_vql_query(vql)
        if async_mode:
             return f"FILE_COLLECTION_STARTED: {json.dumps(results[0] if results else {})}. Please download result via Velociraptor UI when finished."
        return str(results)
    except Exception as e:
        return f"Error collecting file: {e}"
