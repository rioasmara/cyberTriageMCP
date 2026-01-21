#!/usr/bin/env node

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  ErrorCode,
  McpError,
} from '@modelcontextprotocol/sdk/types.js';
import { CyberTriageDatabase } from './database.js';
import { ToolRegistry } from './tools/registry.js';
import * as path from 'path';
import * as fs from 'fs';

const DB_PATH = process.env.CYBERTRIAGE_DB_PATH || path.join(process.cwd(), 'incident_data.ind');

// Validate database exists
if (!fs.existsSync(DB_PATH)) {
  console.error(`Error: Database file not found at ${DB_PATH}`);
  console.error('Please set CYBERTRIAGE_DB_PATH environment variable or place incident_data.ind in the current directory');
  process.exit(1);
}

// Initialize database
const db = new CyberTriageDatabase(DB_PATH);

// Health check
if (!db.healthCheck()) {
  console.error('Error: Database health check failed');
  process.exit(1);
}

// Initialize tool registry
const toolRegistry = new ToolRegistry(db);

// Create MCP server
const server = new Server(
  {
    name: 'cybertriage-mcp-server',
    version: '1.0.0',
  },
  {
    capabilities: {
      tools: {},
    },
  }
);

// List available tools
server.setRequestHandler(ListToolsRequestSchema, async () => {
  return {
    tools: toolRegistry.getAllTools(),
  };
});

// Handle tool calls
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;

  if (!toolRegistry.hasTool(name)) {
    throw new McpError(
      ErrorCode.MethodNotFound,
      `Tool not found: ${name}`
    );
  }

  try {
    const result = await toolRegistry.executeTool(name, args || {}, db);
    
    // Format result for MCP response
    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({
            columns: result.columns || [],
            rows: result.rows || [],
            rowCount: result.rowCount || 0,
            data: result.rows || []
          }, null, 2),
        },
      ],
    };
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : String(error);
    throw new McpError(
      ErrorCode.InternalError,
      `Tool execution failed: ${errorMessage}`
    );
  }
});

// Start server
async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error('CyberTriage MCP server running on stdio');
}

main().catch((error) => {
  console.error('Fatal error:', error);
  process.exit(1);
});
