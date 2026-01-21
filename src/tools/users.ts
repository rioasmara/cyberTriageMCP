import { Tool } from '@modelcontextprotocol/sdk/types.js';
import { CyberTriageDatabase } from '../database.js';

export function createUserTools(db: CyberTriageDatabase): Tool[] {
  return [
    {
      name: 'get_all_user_accounts',
      description: 'Get all user accounts that exist on the system',
      inputSchema: { type: 'object', properties: {} }
    },
    {
      name: 'get_files_accessed_by_user',
      description: 'Get files accessed by a specific user',
      inputSchema: {
        type: 'object',
        properties: {
          username: { type: 'string', description: 'Username/login name' },
          limit: { type: 'number', default: 100 }
        },
        required: ['username']
      }
    },
    {
      name: 'get_user_files_last_login',
      description:
        "Get files accessed by a user within N days prior to the user's most recent successful logon.",
      inputSchema: {
        type: 'object',
        properties: {
          username: { type: 'string', description: 'Username/login name' },
          days: { type: 'number', default: 30, description: 'Days prior to last successful logon' },
          limit: { type: 'number', default: 1000 }
        },
        required: ['username']
      }
    },
    {
      name: 'get_recently_accessed_files',
      description: 'Get the most recently accessed files by any user',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    {
      name: 'get_recently_created_accounts',
      description: 'Get user accounts that have been created recently',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    {
      name: 'get_logon_sessions_by_user',
      description: 'Get logon sessions for a specific user',
      inputSchema: {
        type: 'object',
        properties: {
          username: { type: 'string', description: 'Username/login name' },
          limit: { type: 'number', default: 100 }
        },
        required: ['username']
      }
    },
    {
      name: 'get_successful_logons',
      description: 'Get all successful logon sessions',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    {
      name: 'get_failed_logons',
      description: 'Get all failed logon attempts',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    {
      name: 'get_logon_statistics',
      description: 'Get statistics on incoming vs outgoing logon sessions',
      inputSchema: { type: 'object', properties: {} }
    },
    {
      name: 'get_files_owned_by_user',
      description: 'Get files owned by a specific user account',
      inputSchema: {
        type: 'object',
        properties: {
          username: { type: 'string', description: 'Username/login name' },
          limit: { type: 'number', default: 100 }
        },
        required: ['username']
      }
    },
    {
      name: 'get_user_account_attributes',
      description: 'Get account attributes for a specific user',
      inputSchema: {
        type: 'object',
        properties: {
          username: { type: 'string', description: 'Username/login name' }
        },
        required: ['username']
      }
    }
  ];
}

export async function executeUserTool(
  name: string,
  args: any,
  db: CyberTriageDatabase
): Promise<any> {
  switch (name) {
    case 'get_all_user_accounts': {
      const sql = `
        SELECT 
          os_account_obj_id,
          login_name,
          full_name,
          addr as sid,
          type,
          datetime(created_date/1000, 'unixepoch') as created_date,
          status
        FROM tsk_os_accounts
        ORDER BY login_name
      `;
      return db.query(sql);
    }

    case 'get_files_accessed_by_user': {
      const { username, limit = 100 } = args;
      const sql = `
        SELECT 
          uad.artifact_obj_id,
          uad.user_id,
          uad.user_domain,
          uad.path,
          datetime(uad.access_date/1000, 'unixepoch') as access_date,
          datetime(uad.max_last_access_date/1000, 'unixepoch') as max_access_date
        FROM ct_user_accessed_data uad
        WHERE uad.user_id = ?
        ORDER BY uad.access_date DESC
        LIMIT ?
      `;
      return db.query(sql, [username, limit]);
    }

    case 'get_user_files_last_login': {
      const { username, days = 30, limit = 1000 } = args;
      const daysMs = Math.max(0, Number(days)) * 86400000;

      const sql = `
        WITH last_logon AS (
          SELECT
            ls.start_time AS last_logon_start_time
          FROM ct_logon_sessions ls
          LEFT JOIN tsk_os_accounts oa ON ls.destination_os_account_obj_id = oa.os_account_obj_id
          WHERE ls.status = 'Success'
            AND oa.login_name = ?
            AND ls.start_time IS NOT NULL
          ORDER BY ls.start_time DESC
          LIMIT 1
        )
        SELECT
          uad.artifact_obj_id,
          uad.user_id,
          uad.user_domain,
          uad.path,
          datetime(uad.access_date/1000, 'unixepoch') as access_date,
          datetime(uad.max_last_access_date/1000, 'unixepoch') as max_access_date,
          datetime(ll.last_logon_start_time/1000, 'unixepoch') as last_logon_start_time
        FROM ct_user_accessed_data uad
        CROSS JOIN last_logon ll
        WHERE uad.user_id = ?
          AND COALESCE(uad.max_last_access_date, uad.access_date) BETWEEN (ll.last_logon_start_time - ?) AND ll.last_logon_start_time
        ORDER BY COALESCE(uad.max_last_access_date, uad.access_date) DESC
        LIMIT ?
      `;

      return db.query(sql, [username, username, daysMs, limit]);
    }

    case 'get_recently_accessed_files': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          uad.artifact_obj_id,
          uad.user_id,
          uad.user_domain,
          uad.path,
          datetime(uad.max_last_access_date/1000, 'unixepoch') as max_access_date
        FROM ct_user_accessed_data uad
        ORDER BY uad.max_last_access_date DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_recently_created_accounts': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          os_account_obj_id,
          login_name,
          full_name,
          addr as sid,
          datetime(created_date/1000, 'unixepoch') as created_date
        FROM tsk_os_accounts
        WHERE created_date IS NOT NULL
        ORDER BY created_date DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_logon_sessions_by_user': {
      const { username, limit = 100 } = args;
      const sql = `
        SELECT 
          ls.artifact_obj_id,
          datetime(ls.start_time/1000, 'unixepoch') as start_time,
          datetime(ls.end_time/1000, 'unixepoch') as end_time,
          ls.logon_type,
          ls.direction,
          ls.status,
          ls.destination_ip,
          ls.source_ip,
          ls.destination_host_name,
          ls.source_host_name,
          ls.process,
          oa.login_name
        FROM ct_logon_sessions ls
        LEFT JOIN tsk_os_accounts oa ON ls.destination_os_account_obj_id = oa.os_account_obj_id
        WHERE oa.login_name = ?
        ORDER BY ls.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [username, limit]);
    }

    case 'get_successful_logons': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          ls.artifact_obj_id,
          datetime(ls.start_time/1000, 'unixepoch') as start_time,
          datetime(ls.end_time/1000, 'unixepoch') as end_time,
          ls.logon_type,
          ls.direction,
          ls.destination_ip,
          ls.source_ip,
          ls.destination_host_name,
          ls.source_host_name,
          oa.login_name
        FROM ct_logon_sessions ls
        LEFT JOIN tsk_os_accounts oa ON ls.destination_os_account_obj_id = oa.os_account_obj_id
        WHERE ls.status = 'Success'
        ORDER BY ls.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_failed_logons': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          ls.artifact_obj_id,
          datetime(ls.start_time/1000, 'unixepoch') as start_time,
          ls.logon_type,
          ls.direction,
          ls.status,
          ls.failure_reasons,
          ls.destination_ip,
          ls.source_ip,
          ls.destination_host_name,
          ls.source_host_name
        FROM ct_logon_sessions ls
        WHERE ls.status != 'Success' OR ls.failure_reasons IS NOT NULL
        ORDER BY ls.start_time DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_logon_statistics': {
      const sql = `
        SELECT 
          ls.direction,
          COUNT(*) as count,
          ls.logon_type,
          ls.status
        FROM ct_logon_sessions ls
        GROUP BY ls.direction, ls.logon_type, ls.status
        ORDER BY count DESC
      `;
      return db.query(sql);
    }

    case 'get_files_owned_by_user': {
      const { username, limit = 100 } = args;
      const sql = `
        SELECT 
          f.obj_id,
          f.name,
          CASE
            WHEN f.parent_path IS NULL OR f.parent_path = '' THEN f.name
            ELSE f.parent_path || f.name
          END as path,
          f.size,
          datetime(f.mtime/1000, 'unixepoch') as modified_time,
          oa.login_name,
          oa.full_name
        FROM tsk_files f
        JOIN tsk_os_accounts oa ON f.os_account_obj_id = oa.os_account_obj_id
        WHERE oa.login_name = ?
        ORDER BY f.mtime DESC
        LIMIT ?
      `;
      return db.query(sql, [username, limit]);
    }

    case 'get_user_account_attributes': {
      const { username } = args;
      const sql = `
        SELECT 
          oaa.os_account_obj_id,
          oa.login_name,
          oa.full_name,
          bat.type_name as attribute_type,
          oaa.value_text,
          oaa.value_int32,
          oaa.value_int64,
          datetime(oaa.value_int64/1000, 'unixepoch') as value_timestamp
        FROM tsk_os_account_attributes oaa
        JOIN tsk_os_accounts oa ON oaa.os_account_obj_id = oa.os_account_obj_id
        JOIN blackboard_attribute_types bat ON oaa.attribute_type_id = bat.attribute_type_id
        WHERE oa.login_name = ?
        ORDER BY bat.type_name
      `;
      return db.query(sql, [username]);
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}
