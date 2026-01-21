import { Tool } from '@modelcontextprotocol/sdk/types.js';
import { CyberTriageDatabase } from '../database.js';

export function createFileSystemTools(db: CyberTriageDatabase): Tool[] {
  return [
    {
      name: 'get_files_by_time_range',
      description: 'Get files that were created, modified, or accessed during a specific time period',
      inputSchema: {
        type: 'object',
        properties: {
          startTime: {
            type: 'number',
            description: 'Start timestamp in milliseconds (Unix epoch)'
          },
          endTime: {
            type: 'number',
            description: 'End timestamp in milliseconds (Unix epoch)'
          },
          limit: {
            type: 'number',
            description: 'Maximum number of results to return',
            default: 100
          }
        },
        required: ['startTime', 'endTime']
      }
    },
    {
      name: 'get_largest_files',
      description: 'Get the largest files on the system',
      inputSchema: {
        type: 'object',
        properties: {
          limit: {
            type: 'number',
            description: 'Maximum number of results to return',
            default: 100
          }
        }
      }
    },
    {
      name: 'get_files_by_extension',
      description: 'Get files with specific extensions (e.g., .exe, .dll, .bat, .ps1)',
      inputSchema: {
        type: 'object',
        properties: {
          extensions: {
            type: 'array',
            items: { type: 'string' },
            description: 'Array of file extensions (e.g., [".exe", ".dll"])'
          },
          limit: {
            type: 'number',
            description: 'Maximum number of results to return',
            default: 100
          }
        },
        required: ['extensions']
      }
    },
    {
      name: 'get_files_in_suspicious_locations',
      description: 'Get files in suspicious locations like Temp, AppData, Downloads, Recent folders',
      inputSchema: {
        type: 'object',
        properties: {
          limit: {
            type: 'number',
            description: 'Maximum number of results to return',
            default: 100
          }
        }
      }
    },
    {
      name: 'get_deleted_files',
      description: 'Get files that have been deleted but are still recoverable',
      inputSchema: {
        type: 'object',
        properties: {
          limit: {
            type: 'number',
            description: 'Maximum number of results to return',
            default: 100
          }
        }
      }
    },
    {
      name: 'get_files_with_extension_mismatch',
      description: 'Get files with unusual or mismatched extensions',
      inputSchema: {
        type: 'object',
        properties: {
          limit: {
            type: 'number',
            description: 'Maximum number of results to return',
            default: 100
          }
        }
      }
    },
    {
      name: 'get_recently_modified_files',
      description: 'Get files modified in the last 24 hours before collection',
      inputSchema: {
        type: 'object',
        properties: {
          limit: {
            type: 'number',
            description: 'Maximum number of results to return',
            default: 100
          }
        }
      }
    },
    {
      name: 'get_unknown_files',
      description: 'Get files with no known hash matches (unknown files)',
      inputSchema: {
        type: 'object',
        properties: {
          limit: {
            type: 'number',
            description: 'Maximum number of results to return',
            default: 100
          }
        }
      }
    },
    {
      name: 'get_recycle_bin_files',
      description: 'Get files in the Recycle Bin',
      inputSchema: {
        type: 'object',
        properties: {
          limit: {
            type: 'number',
            description: 'Maximum number of results to return',
            default: 100
          }
        }
      }
    },
    {
      name: 'get_accessed_not_modified_files',
      description: 'Get files that have been accessed but never modified',
      inputSchema: {
        type: 'object',
        properties: {
          limit: {
            type: 'number',
            description: 'Maximum number of results to return',
            default: 100
          }
        }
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
    case 'get_files_by_time_range': {
      const { startTime, endTime, limit = 100 } = args;
      const sql = `
        SELECT 
          obj_id,
          name,
          CASE
            WHEN parent_path IS NULL OR parent_path = '' THEN name
            ELSE parent_path || name
          END as path,
          datetime(ctime/1000, 'unixepoch') as created_time,
          datetime(mtime/1000, 'unixepoch') as modified_time,
          datetime(atime/1000, 'unixepoch') as accessed_time,
          size,
          md5,
          sha256
        FROM tsk_files
        WHERE (mtime BETWEEN ? AND ?) 
           OR (atime BETWEEN ? AND ?)
           OR (ctime BETWEEN ? AND ?)
        ORDER BY mtime DESC
        LIMIT ?
      `;
      return db.query(sql, [startTime, endTime, startTime, endTime, startTime, endTime, limit]);
    }

    case 'get_largest_files': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          obj_id,
          name,
          CASE
            WHEN parent_path IS NULL OR parent_path = '' THEN name
            ELSE parent_path || name
          END as path,
          size,
          datetime(mtime/1000, 'unixepoch') as modified_time,
          md5,
          sha256
        FROM tsk_files
        WHERE type = 1
        ORDER BY size DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_files_by_extension': {
      const { extensions, limit = 100 } = args;
      const placeholders = extensions.map(() => '?').join(',');
      const sql = `
        SELECT 
          obj_id,
          name,
          CASE
            WHEN parent_path IS NULL OR parent_path = '' THEN name
            ELSE parent_path || name
          END as path,
          extension,
          size,
          datetime(mtime/1000, 'unixepoch') as modified_time,
          md5,
          sha256
        FROM tsk_files
        WHERE extension IN (${placeholders})
        ORDER BY mtime DESC
        LIMIT ?
      `;
      return db.query(sql, [...extensions, limit]);
    }

    case 'get_files_in_suspicious_locations': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          obj_id,
          name,
          CASE
            WHEN parent_path IS NULL OR parent_path = '' THEN name
            ELSE parent_path || name
          END as path,
          size,
          datetime(crtime/1000, 'unixepoch') as crtime,
          datetime(ctime/1000, 'unixepoch') as ctime,
          datetime(atime/1000, 'unixepoch') as atime,
          datetime(mtime/1000, 'unixepoch') as modified_time,
          md5,
          sha256
        FROM tsk_files
        WHERE (COALESCE(parent_path, '') || name) LIKE '%/Temp/%' 
           OR (COALESCE(parent_path, '') || name) LIKE '%/AppData/%'
           OR (COALESCE(parent_path, '') || name) LIKE '%/Downloads/%'
           OR (COALESCE(parent_path, '') || name) LIKE '%/Recent/%'
        ORDER BY mtime DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_deleted_files': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          obj_id,
          name,
          CASE
            WHEN parent_path IS NULL OR parent_path = '' THEN name
            ELSE parent_path || name
          END as path,
          size,
          datetime(mtime/1000, 'unixepoch') as modified_time,
          meta_flags
        FROM tsk_files
        WHERE meta_flags & 0x02 = 0x02
        ORDER BY mtime DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_files_with_extension_mismatch': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          f.obj_id,
          f.name,
          CASE
            WHEN f.parent_path IS NULL OR f.parent_path = '' THEN f.name
            ELSE f.parent_path || f.name
          END as path,
          f.extension,
          f.mime_type,
          f.size,
          datetime(f.mtime/1000, 'unixepoch') as modified_time
        FROM tsk_files f
        WHERE f.extension IS NOT NULL 
          AND f.mime_type IS NOT NULL
          AND (
            (f.extension = '.exe' AND f.mime_type NOT LIKE '%executable%')
            OR (f.extension = '.pdf' AND f.mime_type NOT LIKE '%pdf%')
            OR (f.extension = '.jpg' AND f.mime_type NOT LIKE '%image%')
          )
        ORDER BY f.mtime DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_recently_modified_files': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          obj_id,
          name,
          CASE
            WHEN parent_path IS NULL OR parent_path = '' THEN name
            ELSE parent_path || name
          END as path,
          size,
          datetime(mtime/1000, 'unixepoch') as modified_time,
          md5,
          sha256
        FROM tsk_files
        WHERE mtime > (SELECT MAX(added_date_time) FROM data_source_info) - 86400000
        ORDER BY mtime DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_unknown_files': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          obj_id,
          name,
          CASE
            WHEN parent_path IS NULL OR parent_path = '' THEN name
            ELSE parent_path || name
          END as path,
          size,
          datetime(mtime/1000, 'unixepoch') as modified_time,
          md5,
          sha256,
          known
        FROM tsk_files
        WHERE known = 0
        ORDER BY mtime DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_recycle_bin_files': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          obj_id,
          name,
          CASE
            WHEN parent_path IS NULL OR parent_path = '' THEN name
            ELSE parent_path || name
          END as path,
          size,
          datetime(mtime/1000, 'unixepoch') as modified_time
        FROM tsk_files
        WHERE (COALESCE(parent_path, '') || name) LIKE '%$Recycle.Bin%'
        ORDER BY mtime DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_accessed_not_modified_files': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          obj_id,
          name,
          CASE
            WHEN parent_path IS NULL OR parent_path = '' THEN name
            ELSE parent_path || name
          END as path,
          datetime(atime/1000, 'unixepoch') as accessed_time,
          datetime(mtime/1000, 'unixepoch') as modified_time,
          size
        FROM tsk_files
        WHERE atime > mtime
        ORDER BY atime DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}
