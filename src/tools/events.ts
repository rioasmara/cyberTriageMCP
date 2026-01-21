import { Tool } from '@modelcontextprotocol/sdk/types.js';
import { CyberTriageDatabase } from '../database.js';

export function createEventTools(db: CyberTriageDatabase): Tool[] {
  return [
    {
      name: 'get_events_by_time_range',
      description: 'Get Windows events that occurred during a specific time period',
      inputSchema: {
        type: 'object',
        properties: {
          startTime: { type: 'number', description: 'Start timestamp in milliseconds' },
          endTime: { type: 'number', description: 'End timestamp in milliseconds' },
          limit: { type: 'number', default: 100 }
        },
        required: ['startTime', 'endTime']
      }
    },
    {
      name: 'get_most_common_event_ids',
      description: 'Get the most common Windows event IDs',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 50 }
        }
      }
    },
    {
      name: 'get_authentication_failure_events',
      description: 'Get Windows events related to authentication failures',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    {
      name: 'get_events_by_user',
      description: 'Get Windows events involving a specific user',
      inputSchema: {
        type: 'object',
        properties: {
          username: { type: 'string', description: 'Username or SID' },
          limit: { type: 'number', default: 100 }
        },
        required: ['username']
      }
    },
    {
      name: 'get_events_by_log_name',
      description: 'Get events from specific event logs (Security, System, Application)',
      inputSchema: {
        type: 'object',
        properties: {
          logName: { type: 'string', description: 'Event log name (e.g., Security, System)' },
          limit: { type: 'number', default: 100 }
        },
        required: ['logName']
      }
    },
    {
      name: 'get_events_by_keyword',
      description: 'Get Windows events with specific keywords in their payload',
      inputSchema: {
        type: 'object',
        properties: {
          keyword: { type: 'string', description: 'Keyword to search for' },
          limit: { type: 'number', default: 100 }
        },
        required: ['keyword']
      }
    },
    {
      name: 'get_winrm_events',
      description: 'Get WinRM (Windows Remote Management) events',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    {
      name: 'get_events_around_incident',
      description: 'Get events that occurred around the time of a specific incident',
      inputSchema: {
        type: 'object',
        properties: {
          incidentTime: { type: 'number', description: 'Incident timestamp in milliseconds' },
          hoursBefore: { type: 'number', default: 1, description: 'Hours before incident' },
          hoursAfter: { type: 'number', default: 1, description: 'Hours after incident' },
          limit: { type: 'number', default: 100 }
        },
        required: ['incidentTime']
      }
    }
  ];
}

export async function executeEventTool(
  name: string,
  args: any,
  db: CyberTriageDatabase
): Promise<any> {
  switch (name) {
    case 'get_events_by_time_range': {
      const { startTime, endTime, limit = 100 } = args;
      const sql = `
        SELECT 
          we.artifact_obj_id,
          we.log_name,
          we.event_id,
          we.record_id,
          datetime(we.timestamp/1000, 'unixepoch') as event_time,
          we.user_id,
          we.user_domain,
          we.user_sid,
          we.extractor,
          we.payload
        FROM ct_windows_events we
        WHERE we.timestamp BETWEEN ? AND ?
        ORDER BY we.timestamp DESC
        LIMIT ?
      `;
      return db.query(sql, [startTime, endTime, limit]);
    }

    case 'get_most_common_event_ids': {
      const { limit = 50 } = args;
      const sql = `
        SELECT 
          event_id,
          COUNT(*) as count,
          log_name
        FROM ct_windows_events
        GROUP BY event_id, log_name
        ORDER BY count DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_authentication_failure_events': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          we.artifact_obj_id,
          we.log_name,
          we.event_id,
          datetime(we.timestamp/1000, 'unixepoch') as event_time,
          we.user_id,
          we.user_domain,
          we.payload
        FROM ct_windows_events we
        WHERE we.event_id IN (4625, 4648, 4771, 4776)
           OR we.payload LIKE '%failure%'
           OR we.payload LIKE '%failed%'
        ORDER BY we.timestamp DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_events_by_user': {
      const { username, limit = 100 } = args;
      const sql = `
        SELECT 
          we.artifact_obj_id,
          we.log_name,
          we.event_id,
          datetime(we.timestamp/1000, 'unixepoch') as event_time,
          we.user_id,
          we.user_domain,
          we.user_sid,
          we.payload
        FROM ct_windows_events we
        WHERE we.user_id = ? OR we.user_sid = ?
        ORDER BY we.timestamp DESC
        LIMIT ?
      `;
      return db.query(sql, [username, username, limit]);
    }

    case 'get_events_by_log_name': {
      const { logName, limit = 100 } = args;
      const sql = `
        SELECT 
          we.log_name,
          COUNT(*) as count,
          MIN(datetime(we.timestamp/1000, 'unixepoch')) as earliest_event,
          MAX(datetime(we.timestamp/1000, 'unixepoch')) as latest_event
        FROM ct_windows_events we
        WHERE we.log_name LIKE ?
        GROUP BY we.log_name
        ORDER BY count DESC
        LIMIT ?
      `;
      return db.query(sql, [`%${logName}%`, limit]);
    }

    case 'get_events_by_keyword': {
      const { keyword, limit = 100 } = args;
      const sql = `
        SELECT 
          we.artifact_obj_id,
          we.log_name,
          we.event_id,
          datetime(we.timestamp/1000, 'unixepoch') as event_time,
          we.user_id,
          we.payload
        FROM ct_windows_events we
        WHERE we.payload LIKE ?
        ORDER BY we.timestamp DESC
        LIMIT ?
      `;
      return db.query(sql, [`%${keyword}%`, limit]);
    }

    case 'get_winrm_events': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          we.artifact_obj_id,
          we.log_name,
          we.event_id,
          datetime(we.timestamp/1000, 'unixepoch') as event_time,
          we.payload
        FROM ct_windows_events we
        WHERE we.log_name LIKE '%WinRM%'
        ORDER BY we.timestamp DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_events_around_incident': {
      const { incidentTime, hoursBefore = 1, hoursAfter = 1, limit = 100 } = args;
      const startTime = incidentTime - (hoursBefore * 3600000);
      const endTime = incidentTime + (hoursAfter * 3600000);
      const sql = `
        SELECT 
          we.artifact_obj_id,
          we.log_name,
          we.event_id,
          datetime(we.timestamp/1000, 'unixepoch') as event_time,
          we.user_id,
          we.payload
        FROM ct_windows_events we
        WHERE we.timestamp BETWEEN ? AND ?
        ORDER BY we.timestamp DESC
        LIMIT ?
      `;
      return db.query(sql, [startTime, endTime, limit]);
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}
