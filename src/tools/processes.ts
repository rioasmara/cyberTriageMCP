import { Tool } from '@modelcontextprotocol/sdk/types.js';
import { CyberTriageDatabase } from '../database.js';

export function createProcessTools(db: CyberTriageDatabase): Tool[] {
  return [
    {
      name: 'get_all_processes',
      description: 'Get all processes that were running on the system',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', description: 'Maximum number of results', default: 100 }
        }
      }
    },
    {
      name: 'get_elevated_processes',
      description: 'Get processes executed with elevated/admin privileges',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', description: 'Maximum number of results', default: 100 }
        }
      }
    },
    {
      name: 'get_processes_from_suspicious_locations',
      description: 'Get processes executed from suspicious locations (Temp, Downloads, AppData)',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', description: 'Maximum number of results', default: 100 }
        }
      }
    },
    {
      name: 'get_process_dlls',
      description: 'Get DLLs loaded by a specific process',
      inputSchema: {
        type: 'object',
        properties: {
          processName: { type: 'string', description: 'Process name (e.g., "cmd.exe")' },
          limit: { type: 'number', description: 'Maximum number of results', default: 100 }
        },
        required: ['processName']
      }
    },
    {
      name: 'get_processes_with_suspicious_arguments',
      description: 'Get processes with unusual or suspicious command-line arguments',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', description: 'Maximum number of results', default: 100 }
        }
      }
    },
    {
      name: 'get_processes_by_user',
      description: 'Get processes executed by a specific user',
      inputSchema: {
        type: 'object',
        properties: {
          username: { type: 'string', description: 'Username/login name' },
          limit: { type: 'number', description: 'Maximum number of results', default: 100 }
        },
        required: ['username']
      }
    },
    {
      name: 'get_process_tree',
      description: 'Get parent-child relationships between processes (process tree)',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', description: 'Maximum number of results', default: 100 }
        }
      }
    },
    {
      name: 'get_processes_by_time_range',
      description: 'Get processes executed during a specific time window',
      inputSchema: {
        type: 'object',
        properties: {
          startTime: { type: 'number', description: 'Start timestamp in milliseconds' },
          endTime: { type: 'number', description: 'End timestamp in milliseconds' },
          limit: { type: 'number', description: 'Maximum number of results', default: 100 }
        },
        required: ['startTime', 'endTime']
      }
    },
    {
      name: 'get_longest_running_processes',
      description: 'Get processes with the longest execution times',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', description: 'Maximum number of results', default: 100 }
        }
      }
    },
    {
      name: 'get_processes_by_observation_type',
      description: 'Get processes by observation type (LiveSnapshot vs LocalTrace)',
      inputSchema: {
        type: 'object',
        properties: {
          observationType: { 
            type: 'string', 
            enum: ['LocalTrace', 'LiveSnapshot'],
            description: 'Observation type' 
          },
          limit: { type: 'number', description: 'Maximum number of results', default: 100 }
        },
        required: ['observationType']
      }
    },
    {
      name: 'get_latest_process_run',
      description:
        'Get the latest execution of a process by name and/or path, including best-effort user attribution (instance user_id, else OS account tied to process config)',
      inputSchema: {
        type: 'object',
        properties: {
          processName: { type: 'string', description: 'Process name (e.g., "padang-triage.exe")' },
          processPath: { type: 'string', description: 'Full process path (e.g., "/Users/foo/Downloads/a.exe")' }
        }
      }
    }
  ];
}

export async function executeProcessTool(
  name: string,
  args: any,
  db: CyberTriageDatabase
): Promise<any> {
  switch (name) {
    case 'get_all_processes': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          pi.artifact_obj_id,
          pc.name,
          pc.path,
          pc.arguments,
          datetime(pi.start_time/1000, 'unixepoch') as start_time,
          datetime(pi.end_time/1000, 'unixepoch') as end_time,
          pi.pid,
          pi.ppid,
          pi.user_id,
          pi.user_domain,
          pi.elevated_admin_priv,
          pi.observation_type
        FROM ct_process_instances pi
        JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
        ORDER BY pi.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_elevated_processes': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          pi.artifact_obj_id,
          pc.name,
          pc.path,
          pc.arguments,
          datetime(pi.start_time/1000, 'unixepoch') as start_time,
          pi.pid,
          pi.user_id,
          pi.user_domain,
          pi.elevated_admin_priv
        FROM ct_process_instances pi
        JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
        WHERE pi.elevated_admin_priv = 1
        ORDER BY pi.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_processes_from_suspicious_locations': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          pi.artifact_obj_id,
          pc.name,
          pc.path,
          pc.arguments,
          datetime(pi.start_time/1000, 'unixepoch') as start_time,
          pi.pid,
          pi.user_id
        FROM ct_process_instances pi
        JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
        WHERE pc.path LIKE '%/Temp/%'
           OR pc.path LIKE '%/Downloads/%'
           OR pc.path LIKE '%/AppData/Local/%'
           OR pc.path LIKE '%/AppData/Roaming/%'
        ORDER BY pi.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_process_dlls': {
      const { processName, limit = 100 } = args;
      const sql = `
        SELECT 
          pd.process_instance_obj_id,
          pd.path,
          pd.path_md5,
          pc.name as process_name,
          datetime(pi.start_time/1000, 'unixepoch') as process_start_time
        FROM ct_process_dlls pd
        JOIN ct_process_instances pi ON pd.process_instance_obj_id = pi.artifact_obj_id
        JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
        WHERE pc.name = ?
        ORDER BY pi.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [processName, limit]);
    }

    case 'get_processes_with_suspicious_arguments': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          pi.artifact_obj_id,
          pc.name,
          pc.path,
          pc.arguments,
          datetime(pi.start_time/1000, 'unixepoch') as start_time,
          pi.user_id
        FROM ct_process_instances pi
        JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
        WHERE pc.arguments LIKE '%powershell%'
           OR pc.arguments LIKE '%cmd /c%'
           OR pc.arguments LIKE '%base64%'
           OR pc.arguments LIKE '%download%'
           OR pc.arguments LIKE '%wget%'
           OR pc.arguments LIKE '%curl%'
        ORDER BY pi.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_processes_by_user': {
      const { username, limit = 100 } = args;
      const sql = `
        SELECT 
          pi.artifact_obj_id,
          pc.name,
          pc.path,
          pc.arguments,
          datetime(pi.start_time/1000, 'unixepoch') as start_time,
          pi.pid,
          pi.user_id,
          pi.user_domain
        FROM ct_process_instances pi
        JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
        WHERE pi.user_id = ?
        ORDER BY pi.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [username, limit]);
    }

    case 'get_process_tree': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          child.artifact_obj_id as child_id,
          child_pc.name as child_name,
          child.pid as child_pid,
          parent.artifact_obj_id as parent_id,
          parent_pc.name as parent_name,
          parent.pid as parent_pid,
          datetime(child.start_time/1000, 'unixepoch') as child_start_time
        FROM ct_process_instances child
        JOIN ct_process_config child_pc ON child.process_config_obj_id = child_pc.artifact_obj_id
        LEFT JOIN ct_process_instances parent ON child.parent_obj_id = parent.artifact_obj_id
        LEFT JOIN ct_process_config parent_pc ON parent.process_config_obj_id = parent_pc.artifact_obj_id
        ORDER BY child.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_processes_by_time_range': {
      const { startTime, endTime, limit = 100 } = args;
      const sql = `
        SELECT 
          pi.artifact_obj_id,
          pc.name,
          pc.path,
          pc.arguments,
          datetime(pi.start_time/1000, 'unixepoch') as start_time,
          datetime(pi.end_time/1000, 'unixepoch') as end_time,
          pi.pid,
          pi.user_id
        FROM ct_process_instances pi
        JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
        WHERE pi.start_time BETWEEN ? AND ?
        ORDER BY pi.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [startTime, endTime, limit]);
    }

    case 'get_longest_running_processes': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          pi.artifact_obj_id,
          pc.name,
          pc.path,
          datetime(pi.start_time/1000, 'unixepoch') as start_time,
          datetime(pi.end_time/1000, 'unixepoch') as end_time,
          (pi.end_time - pi.start_time) / 1000.0 as duration_seconds,
          pi.pid,
          pi.user_id
        FROM ct_process_instances pi
        JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
        WHERE pi.end_time IS NOT NULL AND pi.end_time > pi.start_time
        ORDER BY duration_seconds DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_processes_by_observation_type': {
      const { observationType, limit = 100 } = args;
      const sql = `
        SELECT 
          pi.observation_type,
          pc.name,
          pc.path,
          datetime(pi.start_time/1000, 'unixepoch') as start_time,
          pi.pid,
          pi.user_id
        FROM ct_process_instances pi
        JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
        WHERE pi.observation_type = ?
        ORDER BY pi.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [observationType, limit]);
    }

    case 'get_latest_process_run': {
      const { processName, processPath } = args ?? {};
      const sql = `
        SELECT 
          pi.artifact_obj_id,
          pc.name,
          pc.path,
          pc.arguments,
          datetime(pi.start_time/1000, 'unixepoch') as start_time,
          datetime(pi.end_time/1000, 'unixepoch') as end_time,
          pi.pid,
          pi.ppid,
          COALESCE(pi.user_id, oa.login_name) as user_id,
          pi.user_domain,
          pi.user_sid,
          pi.elevated_admin_priv,
          pi.observation_type,
          CASE WHEN pi.user_id IS NULL THEN 1 ELSE 0 END as user_inferred
        FROM ct_process_instances pi
        JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
        LEFT JOIN tsk_os_accounts oa ON pc.os_account_obj_id = oa.os_account_obj_id
        WHERE (
          (? IS NOT NULL AND ? != '' AND lower(pc.path) = lower(?))
          OR
          (? IS NOT NULL AND ? != '' AND lower(pc.name) = lower(?))
        )
        ORDER BY pi.start_time DESC
        LIMIT 1
      `;

      // bind params multiple times (sqlite doesn't support named params in better-sqlite3 by default)
      const params = [
        processPath ?? null,
        processPath ?? null,
        processPath ?? null,
        processName ?? null,
        processName ?? null,
        processName ?? null
      ];

      return db.query(sql, params);
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}
