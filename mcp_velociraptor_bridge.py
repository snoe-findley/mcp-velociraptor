from fastmcp import FastMCP

import os, sys
from dotenv import load_dotenv
from velociraptor_api import *
import asyncio

# Parse local .env file if it exists relative to this script
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(SCRIPT_DIR, '.env'))

mcp = FastMCP("velociraptor-mcp")

# add api config path - wrong config and MCP connection will fail
# In Docker, set VELOCIRAPTOR_API_CONFIG env var (default: /config/api_client.yaml)
api_client_config = os.environ.get("VELOCIRAPTOR_API_CONFIG", "")

# If path is relative, resolve it against the script directory instead of CWD to prevent Desktop AppData crashes
if api_client_config and not os.path.isabs(api_client_config) and not api_client_config.startswith("/config"):
    api_client_config = os.path.join(SCRIPT_DIR, api_client_config)

ENABLE_DANGEROUS_TOOLS = os.environ.get("ENABLE_DANGEROUS_TOOLS", "false").lower() == "true"
DANGEROUS_TOOLS_WARNING = (
    "WARNING: This tool is disabled by default.\n"
    "Enabling dangerous tools grants arbitrary code execution and destructive capabilities on endpoints.\n"
    "You accept a significant amount of risk by doing so.\n"
    "To activate, set ENABLE_DANGEROUS_TOOLS=true in your environment variables."
)

if not api_client_config or not os.path.isfile(api_client_config):
    print(
        f"ERROR: VELOCIRAPTOR_API_CONFIG is not set or file not found: '{api_client_config}'\n"
        "Set the VELOCIRAPTOR_API_CONFIG environment variable to the path of your api_client.yaml.",
        file=sys.stderr,
    )
    sys.exit(1)

try:
    init_stub(api_client_config)
except Exception as e:
    print(f"ERROR: Failed to initialize Velociraptor API stub: {e}", file=sys.stderr)
    sys.exit(1)

    
@mcp.tool()
def client_info(hostname: str) -> dict:
    """
    Retrieve client information from the Velociraptor server.

    Args:
        hostname: Hostname or FQDN of the target endpoint.

    Returns:
        A dictionary containing client metadata, including the client_id,
        which can be used to target other artifact collections.
    """
    return find_client_info(hostname)


##
## Fleet Visibility (server-side — no client_id needed)

@mcp.tool()
def list_clients(
    search: str = ".",
    os_filter: str = ".",
    limit: int = 100
) -> list:
    """
    List all endpoints (clients) registered with the Velociraptor server.
    Use this first to see which machines are checking in, their OS, last seen time, and client IDs.

    Args:
        search: Regex to filter by hostname, FQDN, or client_id (default: '.' matches all).
        os_filter: Regex to filter by OS type, e.g. 'windows' or 'linux' (default: '.' matches all).
        limit: Maximum number of clients to return.

    Returns:
        A list of client dictionaries with client_id, hostname, OS, last seen, etc.
    """
    return list_all_clients(search, os_filter, limit)


@mcp.tool()
async def hunt_across_fleet(
    artifact: str,
    parameters: str = "",
    description: str = "",
    os_filter: str = ""
) -> dict:
    """
    Start a hunt — run an artifact collection across ALL endpoints simultaneously.
    Use this for fleet-wide threat hunting or mass triage. Returns a hunt_id to track results.

    Args:
        artifact: Name of the Velociraptor artifact to collect (e.g., 'Windows.System.Pslist').
        parameters: Comma-separated key='value' pairs for artifact parameters.
        description: Human-readable description of this hunt.
        os_filter: Limit hunt to a specific OS: 'windows', 'linux', or 'darwin'.

    Returns:
        Hunt metadata including hunt_id, which can be passed to get_hunt_results.
    """
    return await asyncio.to_thread(start_hunt, artifact, parameters, description, os_filter)


@mcp.tool()
async def get_hunt_results_tool(
    hunt_id: str,
    artifact: str,
    fields: str = "*",
    limit: int = 500
) -> list:
    """
    Retrieve results from a completed hunt.

    Args:
        hunt_id: The hunt ID returned from hunt_across_fleet.
        artifact: The artifact name that was collected in the hunt.
        fields: Comma-separated fields to return.
        limit: Maximum rows to return.

    Returns:
        List of result dictionaries from all endpoints that responded.
    """
    return await asyncio.to_thread(get_hunt_results, hunt_id, artifact, fields, limit)


@mcp.tool()
def run_vql(query: str) -> list | str:
    """
    [DANGEROUS TOOL - DISABLED BY DEFAULT]
    Run an arbitrary VQL query directly on the Velociraptor server.
    This is a power-user tool for advanced analysts who know VQL syntax.
    Use for custom queries not covered by other tools.

    SECURITY WARNING:
    This tool allows arbitrary VQL execution, which can interact with the server and endpoints system.
    This poses a significant security risk. By enabling this tool, you accept all associated risks.

    Args:
        query: A valid VQL query string.

    Returns:
        Query results as a list of dictionaries, or a warning string if disabled.
    """
    if not ENABLE_DANGEROUS_TOOLS:
        return DANGEROUS_TOOLS_WARNING

    try:
        return run_vql_query(query)
    except Exception as e:
        return [{"error": f"VQL query failed: {str(e)}"}]


@mcp.tool()
async def linux_pslist(
    client_id: str,
    ProcessRegex: str = ".",
    Fields: str = "*"
) -> str:
    """
    List running processes on a Linux host.

    Args:
        client_id: The Velociraptor client ID.
        ProcessRegex: Case-insensitive regex to filter process names.
        Fields: Comma-separated string of fields to return.

    Returns:
        Process list as a string or error message.

    """
    artifact = "Linux.Sys.Pslist"
    result_scope = ""
    parameters = build_vql_params(ProcessRegex=ProcessRegex)

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)

@mcp.tool()
async def linux_groups(
    client_id: str,
    GroupFile: str = "/etc/group",
    Fields: str = "*"
) -> str:
    """
    List groups on a Linux host.
    
    Args:
        client_id: The Velociraptor client ID.
        GroupFile: The location of the group file
        Fields: Comma-separated string of fields to return.

    Returns:
        The group names as a string or error message.

    """
    artifact = "Linux.Sys.Groups"
    result_scope = ""
    parameters = build_vql_params(GroupFile=GroupFile)

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)

@mcp.tool()
async def linux_mounts(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    List mounts on a Linux host.
    
    Args:
        client_id: The Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        The mounted filesystems as a string or error message.

    """
    artifact = "Linux.Mounts"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)

@mcp.tool()
async def linux_netstat_enriched(
    client_id: str,
    IPRegex: str = ".",
    PortRegex: str = ".",
    ProcessNameRegex: str = ".",
    UsernameRegex: str = ".",
    ConnectionStatusRegex: str= "LISTEN|ESTAB",
    ProcessPathRegex: str = ".",
    CommandLineRegex: str = ".",
    CallChainRegex: str = ".",
    Fields: str = "*"
) -> str:
    """
    List network connections (netstat) with process metadata on a Linux host.
    
    Args:
        client_id: The Velociraptor client ID.
        IPRegex: Regex to filter remote/local IP addresses.
        PortRegex: Regex to filter local/remote ports (e.g., '^443$').
        ProcessNameRegex: Regex to filter process names.
        UsernameRegex: Regex to filter user accounts associated with the process.
        ConnectionStatusRegex: Regex to filter connection status.
        ProcessPathRegex: Regex to filter full process paths.
        CommandLineRegex: Regex to filter command-line arguments.
        CallChainRegex: Regex to filter process callchain.
        Fields: Comma-separated string of fields to return.

    Returns:
        Netstat results as a string or error message.

    """
    artifact = "Linux.Network.NetstatEnriched"
    result_scope = ""
    parameters = build_vql_params(
        IPRegex=IPRegex,
        PortRegex=PortRegex,
        ProcessNameRegex=ProcessNameRegex,
        UsernameRegex=UsernameRegex,
        ConnectionStatusRegex=ConnectionStatusRegex,
        ProcessPathRegex=ProcessPathRegex,
        CommandLineRegex=CommandLineRegex,
        CallChainRegex=CallChainRegex
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)

@mcp.tool()
async def linux_users(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    List users on a Linux host.
    
    Args:
        client_id: The Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        The user results as a string or error message.

    """
    artifact = "Linux.Sys.Users"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## Linux Forensics — Persistence

@mcp.tool()
async def linux_crontab(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    List all cron jobs on a Linux host.
    Cron is a primary persistence mechanism — attackers often install cron entries
    to maintain access or run malicious scripts on a schedule.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        Crontab entries as a string or error message.
    """
    artifact = "Linux.Sys.Crontab"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def linux_services(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    List systemd services on a Linux host.
    Reveals all enabled/disabled/running services — useful for finding persistence
    via rogue systemd unit files.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        Service list as a string or error message.
    """
    artifact = "Linux.Sys.Services"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def linux_ssh_authorized_keys(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Collect SSH authorized_keys from all user home directories on a Linux host.
    Attackers often add their own SSH public keys for persistent backdoor access.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        SSH authorized keys entries as a string or error message.
    """
    artifact = "Linux.Sys.SSHAuthorizedKeys"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## Linux Forensics — Authentication & User Activity

@mcp.tool()
async def linux_bash_history(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Collect bash shell command history from all users on a Linux host.
    Shows commands executed by each user — critical for understanding attacker
    activity post-compromise.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        Bash history entries as a string or error message.
    """
    artifact = "Linux.Sys.BashHistory"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def linux_ssh_logins(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Parse SSH login events from syslog on a Linux host.
    Shows successful and failed SSH authentication attempts with source IPs,
    usernames, and timestamps — essential for detecting brute force or unauthorized access.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        SSH login events as a string or error message.
    """
    artifact = "Linux.Syslog.SSHLogin"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def linux_last_user_login(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Show last login times for all users on a Linux host (utmp/wtmp).
    Reveals login timestamps, source IPs for remote sessions, and terminal info.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        Last login results as a string or error message.
    """
    artifact = "Linux.Sys.LastUserLogin"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## Linux Forensics — System & Network

@mcp.tool()
async def linux_arp_cache(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Dump the ARP cache on a Linux host.
    Shows IP-to-MAC address mappings for recently communicated hosts on the local network,
    useful for lateral movement analysis and network mapping.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        ARP cache entries as a string or error message.
    """
    artifact = "Linux.Network.ArpCache"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def linux_journal_logs(
    client_id: str,
    SearchRegex: str = ".",
    StartDate: str = "",
    EndDate: str = "",
    Fields: str = "*"
) -> str:
    """
    Search systemd journal logs on a Linux host.
    The journal is the central logging facility on modern Linux systems —
    covers authentication, service events, kernel messages, and application logs.

    Args:
        client_id: Velociraptor client ID.
        SearchRegex: Regex to filter log messages.
        StartDate: Only include entries after this date.
        EndDate: Only include entries before this date.
        Fields: Comma-separated string of fields to return.

    Returns:
        Journal log entries as a string or error message.
    """
    artifact = "Linux.Forensics.Journal"
    result_scope = ""
    parameters = build_vql_params(
        SearchRegex=SearchRegex,
        StartDate=StartDate,
        EndDate=EndDate
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def linux_file_finder(
    client_id: str,
    SearchGlob: str = "/**",
    HashRegex: str = ".",
    YaraRule: str = "",
    Fields: str = "OSPath,Size,Mode,Mtime,Atime,Ctime,MD5,SHA1,SHA256"
) -> str:
    """
    Search a Linux host for specific files by Name, Hash, or YARA (IOC Sweep).
    Useful for sweeping Linux endpoints for webshells, miners, or known IOCs.

    Args:
        client_id: Velociraptor client ID.
        SearchGlob: Glob pattern to search (e.g., '/tmp/**', '/var/www/**/*.php').
        HashRegex: Regex to match file hashes.
        YaraRule: Optional YARA rule for content matching.
        Fields: Comma-separated list of fields to return.

    Returns:
        Matching file results as a string or error message.
    """
    artifact = "Linux.Search.FileFinder"
    result_scope = ""
    parameters = build_vql_params(
        SearchFilesGlob=SearchGlob,
        HashRegex=HashRegex,
        YaraRule=YaraRule
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## ═══════════════════════════════════════════════════════════════
## macOS Tools
## ═══════════════════════════════════════════════════════════════

@mcp.tool()
async def macos_pslist(
    client_id: str,
    ProcessRegex: str = ".",
    Fields: str = "*"
) -> str:
    """
    List running processes on a macOS host.

    Args:
        client_id: Velociraptor client ID.
        ProcessRegex: Regex to filter process names.
        Fields: Comma-separated string of fields to return.

    Returns:
        Process list as a string or error message.
    """
    artifact = "MacOS.Sys.Pslist"
    result_scope = ""
    parameters = build_vql_params(ProcessRegex=ProcessRegex)

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def macos_users(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    List user accounts on a macOS host.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        User list as a string or error message.
    """
    artifact = "MacOS.Sys.Users"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def macos_netstat(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    List network connections on a macOS host with process metadata.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        Network connection results as a string or error message.
    """
    artifact = "MacOS.Network.Netstat"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## macOS — Persistence

@mcp.tool()
async def macos_launch_agents(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    List LaunchAgents and LaunchDaemons on a macOS host.
    These are the primary persistence mechanisms on macOS — plist files in
    /Library/LaunchAgents, /Library/LaunchDaemons, and ~/Library/LaunchAgents
    that auto-start programs on boot or user login.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        Launch agent/daemon entries as a string or error message.
    """
    artifact = "MacOS.Sys.LaunchAgents"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def macos_login_items(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    List login items on a macOS host.
    Login items are applications that launch automatically when a user logs in.
    Attackers abuse these for persistence.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        Login item entries as a string or error message.
    """
    artifact = "MacOS.Sys.LoginItems"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## macOS — User Activity

@mcp.tool()
async def macos_bash_history(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Collect bash and zsh shell command history from all users on a macOS host.
    Shows commands executed by each user including timestamps where available.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        Shell history entries as a string or error message.
    """
    artifact = "MacOS.Sys.BashHistory"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def macos_browser_history(
    client_id: str,
    URLRegex: str = ".",
    Fields: str = "*"
) -> str:
    """
    Collect browser history from Chrome/Chromium-based browsers on a macOS host.
    Useful for tracking phishing clicks, malware downloads, and attacker activity.

    Args:
        client_id: Velociraptor client ID.
        URLRegex: Regex to filter URLs.
        Fields: Comma-separated string of fields to return.

    Returns:
        Browser history results as a string or error message.
    """
    artifact = "MacOS.Applications.Chrome.History"
    result_scope = ""
    parameters = build_vql_params(URLRegex=URLRegex)

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## macOS — Forensics

@mcp.tool()
async def macos_quarantine_events(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Parse the macOS quarantine events database.
    macOS tags files downloaded from the internet with quarantine metadata —
    reveals download URLs, timestamps, and the application that downloaded the file.
    Critical for tracking phishing payloads and malware delivery.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        Quarantine event entries as a string or error message.
    """
    artifact = "MacOS.Forensics.Quarantine"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def macos_tcc_database(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Parse the macOS TCC (Transparency, Consent, and Control) database.
    TCC tracks which applications have been granted permissions like Full Disk Access,
    Screen Recording, Accessibility, etc. Malware often needs TCC permissions to operate.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated string of fields to return.

    Returns:
        TCC database entries as a string or error message.
    """
    artifact = "MacOS.System.TCC"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def macos_file_finder(
    client_id: str,
    SearchGlob: str = "/**",
    HashRegex: str = ".",
    YaraRule: str = "",
    Fields: str = "OSPath,Size,Mode,Mtime,Atime,Ctime,MD5,SHA1,SHA256"
) -> str:
    """
    Search a macOS host for specific files by Name, Hash, or YARA (IOC Sweep).
    Useful for sweeping macOS endpoints for persistence mechanisms or known malware.

    Args:
        client_id: Velociraptor client ID.
        SearchGlob: Glob pattern to search (e.g., '/Users/**/*.plist').
        HashRegex: Regex to match file hashes.
        YaraRule: Optional YARA rule for content matching.
        Fields: Comma-separated list of fields to return.

    Returns:
        Matching file results as a string or error message.
    """
    artifact = "MacOS.Search.FileFinder"
    result_scope = ""
    parameters = build_vql_params(
        SearchFilesGlob=SearchGlob,
        HashRegex=HashRegex,
        YaraRule=YaraRule
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def list_macos_artifacts() -> list[dict]:
    """
    Finds available macOS artifacts on the Velociraptor server.
    """
    vql = """
    LET params(data) = SELECT name FROM data
    SELECT name, description, params(data=parameters) AS parameters
    FROM artifact_definitions()
    WHERE type =~ 'client' AND name =~ '^MacOS\\.'
    """

    def shorten(desc: str) -> str:
        return desc.strip().split(".")[0][:120].rstrip() + "..." if desc else ""

    try:
        results = await asyncio.to_thread(run_vql_query, vql)
        summaries = []
        for r in results:
            summaries.append({
                "name": r["name"],
                "short_description": shorten(r.get("description", "")),
                "parameters": [p["name"] for p in r.get("parameters", [])]
            })
        return summaries
    except Exception as e:
        return [{"error": f"Failed to summarize artifact definitions: {str(e)}"}]


##
## ═══════════════════════════════════════════════════════════════
## Windows Tools
## ═══════════════════════════════════════════════════════════════

@mcp.tool()
async def windows_pslist(
    client_id: str,
    ProcessRegex: str = ".",
    PidRegex: str = ".",
    ExePathRegex: str = ".",
    CommandLineRegex: str = ".",
    UsernameRegex: str = ".",
    Fields: str = "Pid, Ppid, TokenIsElevated, Name, Exe, CommandLine, Username, Authenticode.Trusted"
) -> str:
    """
    List running processes on a Windows host.

    Args:
        client_id: Velociraptor client ID.
        ProcessRegex: Case-insensitive regex to filter process names.
        PidRegex: Regex to filter process IDs.
        ExePathRegex: Regex to filter executable path on disk.
        CommandLineRegex: Regex to filter process command line.
        UsernameRegex: Regex to filter user context of the process.
        Fields: Comma-separated list of fields to return.

    Returns:
        Process list results as a string or error message.
    """
    artifact = "Windows.System.Pslist"
    result_scope = ""
    parameters = build_vql_params(
        ProcessRegex=ProcessRegex,
        PidRegex=PidRegex,
        ExePathRegex=ExePathRegex,
        CommandLineRegex=CommandLineRegex,
        UsernameRegex=UsernameRegex
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)

@mcp.tool()
async def windows_netstat_enriched(
    client_id: str,
    IPRegex: str = ".",
    PortRegex: str = ".",
    ProcessNameRegex: str = ".",
    ProcessPathRegex: str = ".",
    CommandLineRegex: str = ".",
    UsernameRegex: str = ".",
    Fields: str = "Pid,Ppid,Name,Path,CommandLine,Username,Authenticode.Trusted,Type,Status,Laddr,Lport,Raddr,Rport"
) -> str:
    """
    List network connections (netstat) with process metadata on a Windows host.

    Args:
        client_id: Velociraptor client ID.
        IPRegex: Regex to filter remote/local IP addresses.
        PortRegex: Regex to filter local/remote ports (e.g., '^443$').
        ProcessNameRegex: Regex to filter process names.
        ProcessPathRegex: Regex to filter full process paths.
        CommandLineRegex: Regex to filter command-line arguments.
        UsernameRegex: Regex to filter user accounts associated with the process.
        Fields: Comma-separated list of fields to return.

    Returns:
        Netstat results as a string or error message.
    """
    artifact = "Windows.Network.NetstatEnriched"
    result_scope = "/Netstat"
    parameters = build_vql_params(
        IPRegex=IPRegex,
        PortRegex=PortRegex,
        ProcessNameRegex=ProcessNameRegex,
        ProcessPathRegex=ProcessPathRegex,
        CommandLineRegex=CommandLineRegex,
        UsernameRegex=UsernameRegex
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)

##
## Persistence 
@mcp.tool()
async def windows_scheduled_tasks(
    client_id: str,
    Fields: str = "OSPath,Mtime,Command,ExpandedCommand,Arguments,ComHandler,UserId,StartBoundary,Authenticode"
) -> str:
    """
    List scheduled tasks (persistance) with metadata on a Windows host

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Scheduled task results as a string or error message.
    """
    artifact = "Windows.System.TaskScheduler"
    result_scope = "/Analysis"
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_services(
    client_id: str,
    Fields: str = "UserAccount,Created,ServiceDll,FailureCommand,FailureActions,AbsoluteExePath,HashServiceExe,CertinfoServiceExe,HashServiceDll,CertinfoServiceDll"
) -> str:
    """
    List services with metadata on a Windows host.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Service artifact results as a string or error message.
    """
    artifact = "Windows.System.Services"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## User Activity 

@mcp.tool()
async def windows_recentdocs(
    client_id: str,
    Fields: str = "Username,LastWriteTime,Value,Key,MruEntries,HiveName"
) -> str:
    """
    Collect RecentDocs from Registry on a Windows host.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        RecentDocs artifact results as a string or error message.
    """
    artifact = "Windows.Registry.RecentDocs"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_shellbags(
    client_id: str,
    Fields: str = "ModTime,Name,_OSPath,Hive,KeyPath,Description,Path,_RawData,_Parsed"
) -> str:
    """
     Collect Shellbags from Registry on a Windows host.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Shellbags artifact results as a string or error message.
    """
    artifact = "Windows.Forensics.Shellbags"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_mounted_mass_storage_usb(
    client_id: str,
    Fields: str = "KeyLastWriteTimestamp, KeyName, FriendlyName, HardwareID"
) -> str:
    """
        Collect evidence of mounted mass storage from Registry on a Windows host.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Mounted mass storage artifact results as a string or error message.
    """
    artifact = "Windows.Mounted.Mass.Storage"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)

@mcp.tool()
async def windows_evidence_of_download(
    client_id: str,
    Fields: str = "DownloadedFilePath,_ZoneIdentifierContent,FileHash,HostUrl,ReferrerUrl"
) -> str:
    """
    Collect evidence of download from a Windows host.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Evidence of Download artifact results as a string or error message.
    """
    artifact = "Windows.Analysis.EvidenceOfDownload"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)

@mcp.tool()
async def windows_mountpoints2(
    client_id: str,
    Fields: str = "ModifiedTime, MountPoint, Hive, Key"
) -> str:
    """
    Collect MountPoints2 registry entries from a Windows host.
    Shows mounted volumes and network shares — useful for tracking
    lateral movement via mapped drives and removable media usage.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        MountPoints2 registry results as a string or error message.
    """
    artifact = "Windows.Registry.MountPoints2"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## Anti-Forensics Analysis
##

@mcp.tool()
async def windows_event_log_cleared(
    client_id: str,
    DateAfter: str = "",
    DateBefore: str = "",
    Fields: str = "EventTime,Computer,Channel,EventID,EventData,Message"
) -> str:
    """
    Detect cleared Windows Event Logs (Anti-Forensics).
    Searches the System and Security logs for Event IDs 104 (System) and 1102 (Security)
    which indicate that an event log was cleared by a user or attacker to cover their tracks.

    Args:
        client_id: Velociraptor client ID.
        DateAfter: Only include events after this timestamp (ISO 8601).
        DateBefore: Only include events before this timestamp (ISO 8601).
        Fields: Comma-separated list of fields to return.

    Returns:
        Event log clearing entries as a string or error message.
    """
    artifact = "Windows.EventLogs.EvtxHunter"
    result_scope = ""
    EvtxGlob = "%SystemRoot%\\System32\\winevt\\Logs\\*.evtx"
    IdRegex = "^(104|1102)$"
    parameters = build_vql_params(
        EvtxGlob=EvtxGlob,
        IdRegex=IdRegex,
        DateAfter=DateAfter,
        DateBefore=DateBefore
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_timestomp(
    client_id: str,
    DateAfter: str = "",
    DateBefore: str = "",
    Fields: str = "*"
) -> str:
    """
    Detect NTFS Timestomping (Anti-Forensics) on a Windows host.
    Compares the Standard Information (SIA) and File Name (FNA) MFT timestamps.
    If the SIA timestamp is older than the FNA timestamp, the file was likely timestomped
    by an attacker to hide its true creation date.

    Args:
        client_id: Velociraptor client ID.
        DateAfter: Only include entries after this timestamp (ISO 8601).
        DateBefore: Only include entries before this timestamp (ISO 8601).
        Fields: Comma-separated list of fields to return.

    Returns:
        Timestomped files as a string or error message.
    """
    # The standard Velociraptor artifact for detecting timestomping
    artifact = "Windows.NTFS.Timestomp"
    result_scope = ""
    parameters = build_vql_params(
        DateAfter=DateAfter,
        DateBefore=DateBefore
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_shadow_copies(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Enumerate Volume Shadow Copies (VSS) on a Windows host using WMI.
    Ransomware and attackers often delete shadow copies to prevent recovery.
    This tool lists the currently available shadow copies. If none exist on a
    system where they are expected, it may indicate active anti-forensics or ransomware activity.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        VSS shadow copies results as a string or error message.
    """
    artifact = "Windows.System.WMIQuery"
    result_scope = ""
    Query = "SELECT * FROM Win32_ShadowCopy"
    Namespace = "ROOT\\CIMV2"
    parameters = build_vql_params(
        Query=Query,
        Namespace=Namespace
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## Memory Forensics
##

@mcp.tool()
async def windows_process_memory_strings(
    client_id: str,
    SearchString: str,
    ProcessRegex: str = ".",
    PidRegex: str = ".",
    Fields: str = "*"
) -> str:
    """
    Search for a specific string (ASCII or Wide) in the memory of running processes.
    Useful for finding IPs, domains, cleartext credentials, or specific keywords 
    injected into process memory.

    Args:
        client_id: Velociraptor client ID.
        SearchString: The specific string to search for in memory.
        ProcessRegex: Regex to filter which processes to scan (e.g., 'svchost').
        PidRegex: Regex to filter by PID.
        Fields: Comma-separated list of fields to return.

    Returns:
        String matches including process details and memory offsets.
    """
    artifact = "Windows.Detection.Yara.Process"
    result_scope = ""
    # Safely escape the search string for YARA rule generation
    safe_string = SearchString.replace('"', '\\"').replace("'", "\\'")
    YaraRule = f'rule StringMatch {{ strings: $s = "{safe_string}" ascii wide nocase condition: $s }}'
    
    parameters = build_vql_params(
        YaraRule=YaraRule,
        ProcessRegex=ProcessRegex,
        PidRegex=PidRegex
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_malfind(
    client_id: str,
    ProcessRegex: str = ".",
    PidRegex: str = ".",
    Fields: str = "*"
) -> str:
    """
    Run 'Malfind' to detect process injection (Memory Forensics).
    Scans the Virtual Address Descriptor (VAD) of processes for memory regions that are 
    executable (PAGE_EXECUTE_READWRITE) but not backed by a file on disk — a classic indicator 
    of injected code such as Cobalt Strike or Meterpreter.

    Args:
        client_id: Velociraptor client ID.
        ProcessRegex: Regex to target specific processes.
        PidRegex: Regex to target a specific PID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Malfind results including process details and suspicious memory hex dumps.
    """
    artifact = "Windows.Detection.Malfind"
    result_scope = ""
    parameters = build_vql_params(
        ProcessRegex=ProcessRegex,
        PidRegex=PidRegex
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_mutants(
    client_id: str,
    MutantRegex: str = ".",
    ProcessRegex: str = ".",
    Fields: str = "*"
) -> str:
    """
    Enumerate Mutexes (Mutants) on a Windows host for malware detection.
    Many malware strains use specific Mutants to ensure only one instance runs.
    Scanning for known malicious mutant names is a high-fidelity memory forensics technique.

    Args:
        client_id: Velociraptor client ID.
        MutantRegex: Regex to search for specific mutant names.
        ProcessRegex: Regex to filter which processes to examine.
        Fields: Comma-separated list of fields to return.

    Returns:
        List of identified mutants matching the criteria.
    """
    artifact = "Windows.Detection.Mutants"
    result_scope = ""
    parameters = build_vql_params(
        MutantRegex=MutantRegex,
        ProcessRegex=ProcessRegex
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## Evidence of execution
@mcp.tool()
async def windows_execution_amcache(
    client_id: str,
    Fields: str = "FullPath,SHA1,ProgramID,FileDescription,FileVersion,Publisher,CompileTime,LastModified,LastRunTime"
) -> str:
    """
    Collect evidence of execution from Amcache on a Windows host.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Amcache artifact results as a string or error message.
    """
    artifact = "Windows.Detection.Amcache"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_execution_bam(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Extract evidence of execution from the BAM (Background Activity Moderator) registry key on a Windows host.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        BAM artifact results as a string or error message.
    """
    artifact = "Windows.Forensics.Bam"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)

@mcp.tool()
async def windows_execution_activitiesCache(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Evidence of execution from activitiesCache.db (windows timeline) of system activity on a Windows host.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Timeline artifact results as a string or error message.
    """
    artifact = "Windows.Forensics.Timeline"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)

@mcp.tool()
async def windows_execution_userassist(
    client_id: str,
    Fields: str = "Name,User,LastExecution,NumberOfExecutions"
) -> str:
    """
    Extract evidence of execution from UserAssist registry keys.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        UserAssist artifact results as a string or error message.
    """
    artifact = "Windows.Registry.UserAssist"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)

@mcp.tool()
async def windows_execution_shimcache(
    client_id: str,
    Fields: str = "Position,ModificationTime,Path,ExecutionFlag,ControlSet"
) -> str:
    """
    Parse ShimCache (AppCompatCache) entries from the registry on a Windows host.

    Note:
        Presence of a ShimCache entry may not indicate actual execution—only that the file was accessed or observed by the system.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        ShimCache (AppCompatCache) artifact results as a string or error message.
    """
    artifact = "Windows.Registry.AppCompatCache"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_execution_prefetch(
    client_id: str,
    Fields: str = "Binary,CreationTime,LastRunTimes,RunCount,Hash" 
    #"Executable,LastRunTimes,RunCount,PrefetchFileName,Version,Hash,CreationTime,ModificationTime,Binary"
) -> str:
    """
    Parse Prefetch files on a Windows host to identify previously executed programs.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Prefetch artifact results as a string or error message.
    """
    artifact = "Windows.Forensics.Prefetch"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_ntfs_mft_search(
    client_id: str,
    MFTDrive: str = "C:",
    PathRegex: str = ".",
    FileRegex: str = "^velociraptor\\.exe$",
    DateAfter: str = "",
    DateBefore: str = "",
    Fields: str = "*"
) -> str:
    """
    Search the NTFS Master File Table for files by name regex on a Windows host.
    This is a forensic collection and may return many rows. If failure retry with collect_artifact().
    Use this when you need to filter by filename (FileRegex). For path-only MFT queries, use windows_ntfs_mft.

    Args:
        client_id: The Velociraptor client ID.
        MFTDrive: Target drive letter (default is C:).
        FileRegex: Regex to match filenames or folders.
        PathRegex: Regex to match file paths (more costly).
        DateAfter: Filter for files modified/created after this timestamp.
        DateBefore: Filter for files modified/created before this timestamp.
        Fields: Comma-separated string of fields to return.

    Returns:
        A result string or error message.

    """
    artifact = "Windows.NTFS.MFT"
    result_scope = ""
    parameters = build_vql_params(
        MFTDrive=MFTDrive,
        PathRegex=PathRegex,
        FileRegex=FileRegex,
        DateAfter=DateAfter,
        DateBefore=DateBefore
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## Windows Event Logs

@mcp.tool()
async def windows_event_logs(
    client_id: str,
    EvtxGlob: str = "%SystemRoot%\\System32\\winevt\\Logs\\*.evtx",
    SearchRegex: str = ".",
    EventIDRegex: str = ".",
    DateAfter: str = "",
    DateBefore: str = "",
    Fields: str = "EventTime,Computer,Channel,Provider,EventID,EventData,Message"
) -> str:
    """
    Search across Windows Event Logs (EVTX) by keyword, Event ID, or time range.
    Extremely powerful for hunting — covers Security, System, Application, PowerShell, Sysmon, and all other EVTX logs.

    Args:
        client_id: Velociraptor client ID.
        EvtxGlob: Glob pattern for which EVTX files to search (default: all).
        SearchRegex: Regex to search within event data and messages.
        EventIDRegex: Regex to filter by Event ID (e.g., '^4624$' for logon events, '^(4624|4625)$' for logon+failures).
        DateAfter: Only include events after this timestamp (ISO 8601).
        DateBefore: Only include events before this timestamp (ISO 8601).
        Fields: Comma-separated list of fields to return.

    Returns:
        Matching event log entries as a string or error message.
    """
    artifact = "Windows.EventLogs.EvtxHunter"
    result_scope = ""
    parameters = build_vql_params(
        EvtxGlob=EvtxGlob,
        SearchRegex=SearchRegex,
        IdRegex=EventIDRegex,
        DateAfter=DateAfter,
        DateBefore=DateBefore
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_logon_events(
    client_id: str,
    Fields: str = "EventTime,LogonType,TargetUserName,TargetDomainName,IpAddress,IpPort,LogonProcessName,AuthenticationPackageName,WorkstationName"
) -> str:
    """
    Collect Windows logon session events to identify authentication activity.
    Shows logon type (interactive, network, RDP, etc.), source IP, and account details.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Logon event results as a string or error message.
    """
    artifact = "Windows.EventLogs.LogonSessions"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## PowerShell Forensics
##

@mcp.tool()
async def windows_powershell_scriptblock(
    client_id: str,
    SearchRegex: str = ".",
    DateAfter: str = "",
    DateBefore: str = "",
    Fields: str = "EventTime,Computer,EventID,EventData.ScriptBlockText,EventData.Path"
) -> str:
    """
    Search PowerShell Script Block logs (Event ID 4104) on a Windows host.
    This reveals the actual PowerShell code executed by users or attackers, even if obfuscated.

    Args:
        client_id: Velociraptor client ID.
        SearchRegex: Regex to hunt for specific commands or indicators within the script blocks.
        DateAfter: Only include events after this timestamp (ISO 8601).
        DateBefore: Only include events before this timestamp (ISO 8601).
        Fields: Comma-separated list of fields to return.

    Returns:
        PowerShell script block entries as a string or error message.
    """
    artifact = "Windows.EventLogs.EvtxHunter"
    result_scope = ""
    # Specific EVTX file and EventID for PowerShell Script Blocks
    EvtxGlob = "%SystemRoot%\\System32\\winevt\\Logs\\Microsoft-Windows-PowerShell%4Operational.evtx"
    IdRegex = "^4104$"
    parameters = build_vql_params(
        EvtxGlob=EvtxGlob,
        SearchRegex=SearchRegex,
        IdRegex=IdRegex,
        DateAfter=DateAfter,
        DateBefore=DateBefore
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_powershell_history(
    client_id: str,
    SearchRegex: str = ".",
    Fields: str = "*"
) -> str:
    """
    Collect and search PowerShell PSReadLine console history files from a Windows host.
    This file records commands manually typed by users in the PowerShell console, persisting
    across sessions. Extremely valuable for identifying interactive attacker activity.

    Args:
        client_id: Velociraptor client ID.
        SearchRegex: Regex to filter the search results.
        Fields: Comma-separated list of fields to return.

    Returns:
        PowerShell console history entries as a string or error message.
    """
    artifact = "Windows.System.Powershell.PSReadline"
    result_scope = ""
    parameters = build_vql_params(SearchRegex=SearchRegex)

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## Additional Persistence

@mcp.tool()
async def windows_autoruns(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Collect all autorun/startup entries on a Windows host.
    Covers Run/RunOnce registry keys, startup folders, and other auto-start extension points
    beyond scheduled tasks and services.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Startup item results as a string or error message.
    """
    artifact = "Windows.Sys.StartupItems"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_wmi_persistence(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Detect WMI event subscription persistence on a Windows host.
    WMI persistence is a stealthy technique where attackers bind event consumers
    to filters to execute code on triggers (boot, logon, timer, etc.).

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        WMI persistence results as a string or error message.
    """
    artifact = "Windows.Persistence.PermanentWMIEvents"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## Lateral Movement & Remote Access

@mcp.tool()
async def windows_rdp_sessions(
    client_id: str,
    Fields: str = "EventTime,Computer,SourceIP,UserName,LogonType,Description,Channel"
) -> str:
    """
    Collect RDP authentication events on a Windows host.
    Shows both inbound and outbound RDP sessions — critical for tracking lateral movement.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        RDP session results as a string or error message.
    """
    artifact = "Windows.EventLogs.RDPAuth"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_dns_cache(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Dump the DNS client cache on a Windows host.
    Reveals recent DNS resolutions, useful for identifying C2 domains,
    phishing infrastructure, or data exfiltration targets.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        DNS cache entries as a string or error message.
    """
    artifact = "Windows.System.DnsCache"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_hash_search(
    client_id: str,
    SearchGlob: str = "C:\\\\**\\\\*",
    HashRegex: str = ".",
    YaraRule: str = "",
    Fields: str = "OSPath,Size,Mode,Mtime,Atime,Ctime,MD5,SHA1,SHA256"
) -> str:
    """
    Search a Windows host for specific files by Hash, YARA, or Name (IOC Sweep).
    Extremely powerful for finding known bad files across the filesystem.

    Args:
        client_id: Velociraptor client ID.
        SearchGlob: The glob pattern to search (e.g., 'C:\\\\Users\\\\**\\\\*.exe').
        HashRegex: Regex to match against MD5, SHA1, or SHA256 hashes.
        YaraRule: Optional inline YARA rule to scan file contents.
        Fields: Comma-separated list of fields to return.

    Returns:
        Results of the file search as a string or error message.
    """
    artifact = "Windows.Search.FileFinder"
    result_scope = ""
    parameters = build_vql_params(
        SearchFilesGlob=SearchGlob,
        HashRegex=HashRegex,
        YaraRule=YaraRule
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## Filesystem & Evidence Destruction

@mcp.tool()
async def windows_recycle_bin(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Parse the Windows Recycle Bin to recover metadata about deleted files.
    Shows original path, deletion timestamp, and file size — critical for
    detecting anti-forensics or recovering deleted evidence.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        Recycle Bin results as a string or error message.
    """
    artifact = "Windows.Forensics.RecycleBin"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_ntfs_mft(
    client_id: str,
    Device: str = "C:",
    PathRegex: str = ".",
    DateAfter: str = "",
    DateBefore: str = "",
    Fields: str = "FullPath,FileSize,StandardInformation.ModificationTime,FileName.ModificationTime"
) -> str:
    """
    Query the Master File Table (MFT) on a Windows host.
    The MFT is the core index of an NTFS volume. This tool allows for incredibly fast
    searches of file metadata directly from the MFT, bypassing the standard Windows API.

    Args:
        client_id: Velociraptor client ID.
        Device: Target drive letter (default: C:).
        PathRegex: Regex to filter by file path.
        DateAfter: Only include entries after this timestamp (ISO 8601).
        DateBefore: Only include entries before this timestamp (ISO 8601).
        Fields: Comma-separated list of fields to return.

    Returns:
        MFT search results as a string or error message.
    """
    artifact = "Windows.NTFS.MFT"
    result_scope = ""
    parameters = build_vql_params(
        MFTDrive=Device,
        PathRegex=PathRegex,
        DateAfter=DateAfter,
        DateBefore=DateBefore
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_usn_journal(
    client_id: str,
    Device: str = "C:",
    FileNameRegex: str = ".",
    PathRegex: str = ".",
    DateAfter: str = "",
    DateBefore: str = "",
    Fields: str = "Usn,Timestamp,Filename,FullPath,Reason,FileAttributes,SourceInfo"
) -> str:
    """
    Parse the NTFS USN (Update Sequence Number) change journal on a Windows host.
    The USN journal records all file create, delete, rename, and modification events.
    More comprehensive than MFT alone for building a file activity timeline.

    Args:
        client_id: Velociraptor client ID.
        Device: Target drive letter (default: C:).
        FileNameRegex: Regex to filter by filename.
        PathRegex: Regex to filter by file path.
        DateAfter: Only include entries after this timestamp.
        DateBefore: Only include entries before this timestamp.
        Fields: Comma-separated list of fields to return.

    Returns:
        USN journal results as a string or error message.
    """
    artifact = "Windows.Forensics.Usn"
    result_scope = ""
    parameters = build_vql_params(
        Device=Device,
        FileNameRegex=FileNameRegex,
        PathRegex=PathRegex,
        DateAfter=DateAfter,
        DateBefore=DateBefore
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_srum(
    client_id: str,
    Fields: str = "*"
) -> str:
    """
    Parse the System Resource Usage Monitor (SRUM) database on a Windows host.
    SRUM tracks 30-60 days of application resource usage including network bytes
    sent/received per-application — invaluable for detecting data exfiltration.

    Args:
        client_id: Velociraptor client ID.
        Fields: Comma-separated list of fields to return.

    Returns:
        SRUM results as a string or error message.
    """
    artifact = "Windows.Forensics.SRUM"
    result_scope = ""
    parameters = ""  # No parameters for this artifact

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def windows_browser_history(
    client_id: str,
    URLRegex: str = ".",
    Fields: str = "URL,Title,LastVisitTime,VisitCount,TypedCount,BrowserType,User"
) -> str:
    """
    Collect browser history from Chromium-based browsers (Chrome, Edge, Brave) on a Windows host.
    Useful for tracking phishing clicks, malware downloads, and attacker web activity.

    Args:
        client_id: Velociraptor client ID.
        URLRegex: Regex to filter URLs.
        Fields: Comma-separated list of fields to return.

    Returns:
        Browser history results as a string or error message.
    """
    artifact = "Windows.Applications.Chrome.History"
    result_scope = ""
    parameters = build_vql_params(URLRegex=URLRegex)

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def get_collection_results(
    client_id: str,
    flow_id: str,
    artifact: str,
    fields: str = "*",
    max_retries: int = 10,
    retry_delay: int = 30
) -> str:
    """
    Retrieve Velociraptor collection results for a given client, flow ID, and artifact.
    Waits and retries if the flow hasn't finished or if no results are immediately available.

    Args:
        client_id: The Velociraptor client ID.
        flow_id: The flow ID returned from the initial collection.
        artifact: The name of the artifact collected (e.g., Windows.NTFS.MFT).
        fields: Comma-separated string of fields to return (default is "*").
        max_retries: Number of times to retry if the flow hasn't finished or no results yet.
        retry_delay: Time (in seconds) to wait between retries.

    Returns:
        Collection results as a string or an error message.
    """
    for attempt in range(max_retries):
        status = await asyncio.to_thread(get_flow_status, client_id, flow_id, artifact)
        if status != "FINISHED":
            await asyncio.sleep(retry_delay)
            continue

        result = await asyncio.to_thread(get_flow_results, client_id, flow_id, artifact, fields)
        return result

    return "No results found after multiple retries or the flow did not finish."


@mcp.tool()
async def collect_artifact(
    client_id: str,
    artifact: str,
    parameters: str = ""
) -> str:
    """
    Start a Velociraptor artifact collection on an endpoint.
    Returns the flow_id immediately so results can be retrieved later with get_collection_results.

    Args:
        client_id: Velociraptor client ID to target.
        artifact: Name of the Velociraptor artifact to collect.
        parameters: A comma-separated string of key='value' pairs to pass to the artifact.

    Returns:
        A dictionary containing the flow_id and artifact metadata.
    """

    # Start the collection
    response = await asyncio.to_thread(start_collection, client_id, artifact, parameters)

    # Ensure the response contains the flow ID
    if not isinstance(response, list) or not response or "flow_id" not in response[0]:
        return f"Failed to start collection: {response}"

    return response[0]


@mcp.tool()
async def collect_forensic_triage(
    client_id: str
) -> str:
    """
    Collect forensic triage files using the Windows.KapeFiles.Targets artifact.
    Collects MFT, Registry Hives, and Event Logs for offline analysis.
    Returns flow metadata — use get_collection_results to retrieve the data.

    Args:
        client_id: Velociraptor client ID.

    Returns:
        Collection flow metadata including flow_id.
    """
    artifact = "Windows.KapeFiles.Targets"
    parameters = "_BasicCollection='Y'"

    return await asyncio.to_thread(start_collection, client_id, artifact, parameters)

@mcp.tool()
async def list_windows_artifacts() -> list[dict]:
    """
    Finds Availible Windows artifacts. 

    Generally paramaters that target filename regexs are more performant in NTFS queries: MFT, USN and can also be used to target top level folders.
    A Path glob is performant, and path regex is useful to specifically filter locations.
    """
    vql = """
    LET params(data) = SELECT name FROM data
    SELECT name, description, params(data=parameters) AS parameters
    FROM artifact_definitions()
    WHERE type =~ 'client' AND name =~ '^windows\\.'
    """

    def shorten(desc: str) -> str:
        return desc.strip().split(".")[0][:120].rstrip() + "..." if desc else ""

    try:
        results = await asyncio.to_thread(run_vql_query, vql)
        summaries = []
        for r in results:
            summaries.append({
                "name": r["name"],
                "short_description": shorten(r.get("description", "")),
                "parameters": [p["name"] for p in r.get("parameters", [])]
            })
        return summaries
    except Exception as e:
        return [{"error": f"Failed to summarize artifact definitions: {str(e)}"}]

@mcp.tool()
async def list_linux_artifacts() -> list[dict]:
    """
    Finds Availible Linux artifacts. 

    """
    vql = """
    LET params(data) = SELECT name FROM data
    SELECT name, description, params(data=parameters) AS parameters
    FROM artifact_definitions()
    WHERE type =~ 'client' AND name =~ 'linux\\.'
    """

    def shorten(desc: str) -> str:
        return desc.strip().split(".")[0][:120].rstrip() + "..." if desc else ""

    try:
        results = await asyncio.to_thread(run_vql_query, vql)
        summaries = []
        for r in results:
            summaries.append({
                "name": r["name"],
                "short_description": shorten(r.get("description", "")),
                "parameters": [p["name"] for p in r.get("parameters", [])]
            })
        return summaries
    except Exception as e:
        return [{"error": f"Failed to summarize artifact definitions: {str(e)}"}]


##
## ═══════════════════════════════════════════════════════════════
## Malware & Threat Detection — YARA
## ═══════════════════════════════════════════════════════════════

@mcp.tool()
async def yara_scan_files(
    client_id: str,
    YaraRule: str,
    FileNameRegex: str = ".",
    PathRegex: str = ".",
    DriveLetter: str = "C:",
    Fields: str = "*"
) -> str:
    """
    Scan files on a Windows endpoint using YARA rules via NTFS raw access.
    Accepts inline YARA rules as a string — the LLM can generate and deploy
    detection rules dynamically. Bypasses OS file locks.

    Args:
        client_id: Velociraptor client ID.
        YaraRule: Inline YARA rule string (e.g., 'rule test { strings: $a = "malware" condition: $a }').
        FileNameRegex: Regex to filter filenames to scan.
        PathRegex: Regex to filter file paths to scan.
        DriveLetter: Target drive letter (default: C:).
        Fields: Comma-separated string of fields to return.

    Returns:
        YARA match results as a string or error message.
    """
    artifact = "Windows.Detection.Yara.NTFS"
    result_scope = ""
    parameters = build_vql_params(
        YaraRule=YaraRule,
        FileNameRegex=FileNameRegex,
        PathRegex=PathRegex,
        DriveLetter=DriveLetter
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def yara_scan_process(
    client_id: str,
    YaraRule: str,
    ProcessRegex: str = ".",
    PidRegex: str = ".",
    Fields: str = "*"
) -> str:
    """
    Scan running process memory on a Windows endpoint using YARA rules.
    Detects in-memory-only malware, injected shellcode, and fileless threats
    that wouldn't appear on disk.

    Args:
        client_id: Velociraptor client ID.
        YaraRule: Inline YARA rule string.
        ProcessRegex: Regex to filter process names to scan.
        PidRegex: Regex to filter specific PIDs.
        Fields: Comma-separated string of fields to return.

    Returns:
        YARA match results including matched process and rule details.
    """
    artifact = "Windows.Detection.Yara.Process"
    result_scope = ""
    parameters = build_vql_params(
        YaraRule=YaraRule,
        ProcessRegex=ProcessRegex,
        PidRegex=PidRegex
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


@mcp.tool()
async def linux_yara_scan(
    client_id: str,
    YaraRule: str,
    ProcessRegex: str = ".",
    PidRegex: str = ".",
    Fields: str = "*"
) -> str:
    """
    Scan running process memory on a Linux endpoint using YARA rules.
    Detects in-memory malware, injected code, and fileless threats on Linux hosts.

    Args:
        client_id: Velociraptor client ID.
        YaraRule: Inline YARA rule string.
        ProcessRegex: Regex to filter process names to scan.
        PidRegex: Regex to filter specific PIDs.
        Fields: Comma-separated string of fields to return.

    Returns:
        YARA match results including matched process and rule details.
    """
    artifact = "Linux.Detection.Yara.Process"
    result_scope = ""
    parameters = build_vql_params(
        YaraRule=YaraRule,
        ProcessRegex=ProcessRegex,
        PidRegex=PidRegex
    )

    return await asyncio.to_thread(realtime_collection, client_id, artifact, parameters, Fields, result_scope)


##
## Active Response & Remediation
##

@mcp.tool()
async def quarantine_host(
    client_id: str
) -> dict | str:
    """
    [DANGEROUS TOOL - DISABLED BY DEFAULT]
    Quarantine (network-isolate) a Windows host using the Windows.Remediation.Quarantine artifact.
    This blocks all network traffic except communication with the Velociraptor server.

    SECURITY WARNING:
    Isolating a host is a highly disruptive action that can take down critical business infrastructure.
    By enabling this tool, you accept a significant amount of risk.

    Args:
        client_id: Velociraptor client ID.

    Returns:
        Status of the quarantine action, or a warning string if disabled.
    """
    if not ENABLE_DANGEROUS_TOOLS:
        return DANGEROUS_TOOLS_WARNING

    return await asyncio.to_thread(quarantine_client, client_id)


@mcp.tool()
async def unquarantine_host(
    client_id: str
) -> dict:
    """
    Remove quarantine (network isolation) from a Windows host.

    Args:
        client_id: Velociraptor client ID.

    Returns:
        Status of the unquarantine action.
    """
    return await asyncio.to_thread(unquarantine_client, client_id)


@mcp.tool()
async def kill_process(
    client_id: str,
    pid: int
) -> str:
    """
    [DANGEROUS TOOL - DISABLED BY DEFAULT]
    Kill a running process on a target endpoint by PID.
    
    SECURITY WARNING:
    Killing processes on a remote endpoint is a destructive capability that could crash systems
    or affect essential services. You accept a significant risk by enabling this tool.

    Args:
        client_id: Velociraptor client ID.
        pid: The Process ID to terminate.
        
    Returns:
        Results of the kill process action, or a warning string if disabled.
    """
    if not ENABLE_DANGEROUS_TOOLS:
        return DANGEROUS_TOOLS_WARNING

    return await asyncio.to_thread(kill_remote_process, client_id, pid)


@mcp.tool()
async def collect_file(
    client_id: str,
    path: str
) -> str:
    """
    Collect (download) a specific file from a remote endpoint.
    Retrieves the file for offline analysis or backup.
    
    Args:
        client_id: Velociraptor client ID.
        path: File path on the endpoint (can use glob patterns).
        
    Returns:
        Results including the flow ID to check for completion.
    """
    return await asyncio.to_thread(collect_remote_file, client_id, path)


if __name__ == "__main__":
    transport = os.environ.get("MCP_TRANSPORT", "streamable-http").lower()
    
    if transport == "sse":
        host = os.environ.get("MCP_HOST", "0.0.0.0")
        port = int(os.environ.get("MCP_PORT", "8088"))
        print(f"Starting FastMCP over SSE on {host}:{port}", file=sys.stderr)
        mcp.run(transport="sse", host=host, port=port)
    elif transport == "streamable-http":
        host = os.environ.get("MCP_HOST", "127.0.0.1") if os.environ.get("DOCKER_CONTAINER") != "true" else "0.0.0.0"
        host = os.environ.get("MCP_HOST", host)
        port = int(os.environ.get("MCP_PORT", "8088"))
        print(f"Starting FastMCP over Streamable HTTP on {host}:{port}", file=sys.stderr)
        # Note: streamable-http is available in FastMCP 2.3.0+
        mcp.run(transport="streamable-http", host=host, port=port)
    else:
        mcp.run(transport="stdio")

