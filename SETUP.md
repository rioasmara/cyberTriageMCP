# Setup Instructions

## Prerequisites

1. **Node.js 18+** - Install from [nodejs.org](https://nodejs.org/)
2. **npm** - Comes with Node.js
3. **CyberTriage Database** - Place `incident_data.ind` in the project root or set `CYBERTRIAGE_DB_PATH`

## Installation Steps

```bash
# 1. Navigate to project directory
cd /opt/rio/Project/cyberTriageMCP

# 2. Install dependencies
npm install

# 3. Build the project
npm run build

# 4. Verify build
ls -la dist/
```

## Configuration

### Option 1: Environment Variable

```bash
export CYBERTRIAGE_DB_PATH=/path/to/incident_data.ind
```

### Option 2: Place database in project root

```bash
cp /path/to/incident_data.ind /opt/rio/Project/cyberTriageMCP/
```

## Testing

### Test Database Connection

```bash
# Test if database is accessible
node -e "
const Database = require('better-sqlite3');
const db = new Database('incident_data.ind', { readonly: true });
console.log('Database connected:', db.prepare('SELECT COUNT(*) FROM tsk_files').get());
db.close();
"
```

### Test MCP Server

```bash
# Run the server (it will communicate via stdio)
node dist/index.js
```

## Claude Desktop Configuration

Add to `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or equivalent:

```json
{
  "mcpServers": {
    "cybertriage": {
      "command": "node",
      "args": ["/opt/rio/Project/cyberTriageMCP/dist/index.js"],
      "env": {
        "CYBERTRIAGE_DB_PATH": "/opt/rio/Project/cyberTriageMCP/incident_data.ind"
      }
    }
  }
}
```

## Troubleshooting

### Database Not Found

```
Error: Database file not found at /path/to/incident_data.ind
```

**Solution**: Set `CYBERTRIAGE_DB_PATH` environment variable or place database in project root.

### Module Not Found

```
Error: Cannot find module '@modelcontextprotocol/sdk'
```

**Solution**: Run `npm install` to install dependencies.

### Build Errors

```
Error: TypeScript compilation failed
```

**Solution**: 
1. Check TypeScript version: `npx tsc --version`
2. Ensure all dependencies are installed: `npm install`
3. Check for syntax errors in source files

## Development Mode

```bash
# Watch mode - rebuilds on file changes
npm run dev
```

## Project Structure

```
cyberTriageMCP/
├── src/
│   ├── index.ts              # Main MCP server entry point
│   ├── database.ts           # Database connection utilities
│   └── tools/
│       ├── registry.ts       # Tool registry and dispatcher
│       ├── fileSystem.ts     # File system analysis tools
│       ├── processes.ts      # Process analysis tools
│       ├── users.ts          # User activity tools
│       ├── events.ts         # Windows event log tools
│       └── other.ts          # Other tools (network, devices, etc.)
├── dist/                     # Compiled JavaScript (generated)
├── package.json              # Dependencies and scripts
├── tsconfig.json             # TypeScript configuration
└── README.md                 # Documentation
```

## Available Tools

The server exposes 50+ forensic analysis tools. See `README.md` for complete list.

## Next Steps

1. Install dependencies: `npm install`
2. Build project: `npm run build`
3. Configure AI agent to use MCP server
4. Start querying the CyberTriage database!
