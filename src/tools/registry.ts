import { Tool } from '@modelcontextprotocol/sdk/types.js';
import { CyberTriageDatabase } from '../database.js';
import { createFileSystemTools, executeFileSystemTool } from './fileSystem.js';
import { createProcessTools, executeProcessTool } from './processes.js';
import { createUserTools, executeUserTool } from './users.js';
import { createEventTools, executeEventTool } from './events.js';
import { createOtherTools, executeOtherTool } from './other.js';

export interface ToolExecutor {
  (name: string, args: any, db: CyberTriageDatabase): Promise<any>;
}

export class ToolRegistry {
  private tools: Map<string, Tool> = new Map();
  private executors: Map<string, ToolExecutor> = new Map();

  constructor(db: CyberTriageDatabase) {
    this.registerCategory('fileSystem', createFileSystemTools(db), executeFileSystemTool);
    this.registerCategory('processes', createProcessTools(db), executeProcessTool);
    this.registerCategory('users', createUserTools(db), executeUserTool);
    this.registerCategory('events', createEventTools(db), executeEventTool);
    this.registerCategory('other', createOtherTools(db), executeOtherTool);
  }

  private registerCategory(
    category: string,
    tools: Tool[],
    executor: ToolExecutor
  ): void {
    for (const tool of tools) {
      this.tools.set(tool.name, tool);
      this.executors.set(tool.name, executor);
    }
  }

  getAllTools(): Tool[] {
    return Array.from(this.tools.values());
  }

  getTool(name: string): Tool | undefined {
    return this.tools.get(name);
  }

  async executeTool(name: string, args: any, db: CyberTriageDatabase): Promise<any> {
    const executor = this.executors.get(name);
    if (!executor) {
      throw new Error(`Tool not found: ${name}`);
    }
    return executor(name, args, db);
  }

  hasTool(name: string): boolean {
    return this.tools.has(name);
  }
}
