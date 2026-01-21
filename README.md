# CyberTriage MCP Server

An MCP (Model Context Protocol) server that provides AI agents with access to CyberTriage incident database forensic analysis capabilities.

## Features

This MCP server exposes **50+ forensic analysis tools** organized into categories:

- **File System Analysis** (10 tools) - File modifications, sizes, extensions, suspicious locations
- **Process Analysis** (10 tools) - Process execution, privileges, command lines, DLLs
- **User Activity & Accounts** (10 tools) - User accounts, file access, logon sessions
- **Windows Event Logs** (8 tools) - Event analysis, authentication, specific logs
- **Network Activity** (2 tools) - IP addresses, DNS mappings
- **Device Connections** (2 tools) - USB devices, connection patterns
- **Security Analysis** (2 tools) - Unsigned files, suspicious artifacts
- **Artifact Analysis** (3 tools) - Artifact types, attributes
- **Web Activity** (3 tools) - Bookmarks, history, downloads
- **File Integrity & Hashes** (3 tools) - Hash lookups, duplicates
- **Timeline Analysis** (1 tool) - Chronological event reconstruction
- **Statistics** (2 tools) - Overall metrics

## Prerequisites

- Node.js 18+ 
- TypeScript 5+
- CyberTriage incident database file (`incident_data.ind`)

## Installation

```bash
# Install dependencies
npm install

# Build the project
npm run build
```

## Configuration

Set the database path using environment variable or place `incident_data.ind` in the project root:

```bash
export CYBERTRIAGE_DB_PATH=/path/to/incident_data.ind
```

## Usage

### Running the Server

```bash
# Production
npm start

# Development (with watch mode)
npm run dev
```

The server communicates via stdio using the MCP protocol.

### Connecting an AI Agent

Configure your AI agent (Claude Desktop, ChatGPT, etc.) to use this MCP server:

**Claude Desktop Configuration** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "cybertriage": {
      "command": "node",
      "args": ["/path/to/cyberTriageMCP/dist/index.js"],
      "env": {
        "CYBERTRIAGE_DB_PATH": "/path/to/incident_data.ind"
      }
    }
  }
}
```

### Example Tool Calls

Once connected, AI agents can call tools like:

- `get_files_by_time_range` - Get files modified in a time period
- `get_elevated_processes` - Find processes with admin privileges
- `get_authentication_failure_events` - Find failed login attempts
- `get_usb_devices` - List USB devices connected
- `get_unsigned_files` - Find unsigned executables
- `get_timeline` - Build a chronological timeline

## Available Tools

### File System Tools

- `get_files_by_time_range` - Files created/modified/accessed in time range
- `get_largest_files` - Largest files on system
- `get_files_by_extension` - Files with specific extensions
- `get_files_in_suspicious_locations` - Files in Temp/AppData/etc.
- `get_deleted_files` - Deleted but recoverable files
- `get_files_with_extension_mismatch` - Files with mismatched extensions
- `get_recently_modified_files` - Files modified in last 24h
- `get_unknown_files` - Files with no known hash matches
- `get_recycle_bin_files` - Files in Recycle Bin
- `get_accessed_not_modified_files` - Accessed but never modified

### Process Tools

- `get_all_processes` - All processes on system
- `get_elevated_processes` - Processes with admin privileges
- `get_processes_from_suspicious_locations` - Processes from suspicious paths
- `get_process_dlls` - DLLs loaded by process
- `get_processes_with_suspicious_arguments` - Processes with suspicious args
- `get_processes_by_user` - Processes by user
- `get_process_tree` - Process parent-child relationships
- `get_processes_by_time_range` - Processes in time window
- `get_longest_running_processes` - Longest running processes
- `get_processes_by_observation_type` - Processes by observation type

### User Tools

- `get_all_user_accounts` - All user accounts
- `get_files_accessed_by_user` - Files accessed by user
- `get_recently_accessed_files` - Most recently accessed files
- `get_recently_created_accounts` - Recently created accounts
- `get_logon_sessions_by_user` - Logon sessions for user
- `get_successful_logons` - Successful logons
- `get_failed_logons` - Failed logon attempts
- `get_logon_statistics` - Logon statistics
- `get_files_owned_by_user` - Files owned by user
- `get_user_account_attributes` - User account attributes

### Event Tools

- `get_events_by_time_range` - Events in time period
- `get_most_common_event_ids` - Most common event IDs
- `get_authentication_failure_events` - Authentication failure events
- `get_events_by_user` - Events involving user
- `get_events_by_log_name` - Events from specific logs
- `get_events_by_keyword` - Events with keywords in payload
- `get_winrm_events` - WinRM events
- `get_events_around_incident` - Events around incident time

### Other Tools

- `get_network_addresses` - Network addresses
- `get_dns_ip_mappings` - DNS to IP mappings
- `get_usb_devices` - USB devices
- `get_devices_by_time_range` - Devices in time range
- `get_unsigned_files` - Unsigned files
- `get_high_priority_artifacts` - High priority artifacts
- `get_hashset_hits` - Known malicious files
- `get_artifacts_by_type` - Artifacts by type
- `get_artifact_attributes` - Artifact attributes
- `get_most_common_artifact_types` - Most common artifact types
- `get_web_bookmarks` - Web bookmarks
- `get_web_history` - Web history
- `get_web_downloads` - Web downloads
- `get_files_by_md5` - Files by MD5 hash
- `get_files_by_sha256` - Files by SHA256 hash
- `get_duplicate_files` - Duplicate files
- `get_timeline` - Chronological timeline
- `get_investigation_statistics` - Investigation statistics
- `get_file_type_distribution` - File type distribution

## Response Format

All tools return results in a consistent format:

```json
{
  "columns": ["column1", "column2", ...],
  "rows": [
    ["value1", "value2", ...],
    ...
  ],
  "rowCount": 10,
  "data": [...]
}
```

## Development

### Project Structure

```
src/
  ├── index.ts              # Main MCP server
  ├── database.ts           # Database connection and utilities
  ├── tools/
  │   ├── registry.ts       # Tool registry
  │   ├── fileSystem.ts     # File system tools
  │   ├── processes.ts      # Process analysis tools
  │   ├── users.ts          # User activity tools
  │   ├── events.ts         # Event log tools
  │   └── other.ts          # Other tools (network, devices, etc.)
```

### Adding New Tools

1. Add tool definition to appropriate category file in `src/tools/`
2. Implement executor function in the same file
3. Register the category in `src/tools/registry.ts`

Example:

```typescript
// In src/tools/fileSystem.ts
export function createFileSystemTools(db: CyberTriageDatabase): Tool[] {
  return [
    {
      name: 'my_new_tool',
      description: 'Description of what the tool does',
      inputSchema: {
        type: 'object',
        properties: {
          param1: { type: 'string', description: 'Parameter description' }
        },
        required: ['param1']
      }
    }
  ];
}

export async function executeFileSystemTool(
  name: string,
  args: any,
  db: CyberTriageDatabase
): Promise<any> {
  switch (name) {
    case 'my_new_tool': {
      const { param1 } = args;
      const sql = `SELECT * FROM table WHERE column = ?`;
      return db.query(sql, [param1]);
    }
    // ... other cases
  }
}
```

## License

MIT

## Support

For issues or questions, please refer to the CyberTriage documentation or create an issue in the repository.
