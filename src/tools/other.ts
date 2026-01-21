import { Tool } from '@modelcontextprotocol/sdk/types.js';
import { CyberTriageDatabase } from '../database.js';

// Network, Devices, Security, Artifacts, Web, Timeline, etc.
export function createOtherTools(db: CyberTriageDatabase): Tool[] {
  return [
    // Network
    {
      name: 'get_network_addresses',
      description: 'Get network addresses (IPs and hostnames) associated with hosts',
      inputSchema: { type: 'object', properties: {} }
    },
    {
      name: 'get_dns_ip_mappings',
      description: 'Get DNS names mapped to IP addresses',
      inputSchema: { type: 'object', properties: {} }
    },
    {
      name: 'get_outbound_network_connections',
      description: 'Get applications with outbound network connections, including destination IP addresses and ports',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    // Devices
    {
      name: 'get_usb_devices',
      description: 'Get USB devices that were connected to the system',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    {
      name: 'get_devices_by_time_range',
      description: 'Get devices connected during a specific time period',
      inputSchema: {
        type: 'object',
        properties: {
          startTime: { type: 'number' },
          endTime: { type: 'number' },
          limit: { type: 'number', default: 100 }
        },
        required: ['startTime', 'endTime']
      }
    },
    // Security
    {
      name: 'get_unsigned_files',
      description: 'Get files that are unsigned or have verification failures',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    {
      name: 'get_high_priority_artifacts',
      description: 'Get artifacts with high significance or priority scores',
      inputSchema: {
        type: 'object',
        properties: {
          minSignificance: { type: 'number', default: 50 },
          minPriority: { type: 'number', default: 50 },
          limit: { type: 'number', default: 100 }
        }
      }
    },
    {
      name: 'get_hashset_hits',
      description: 'Get hashset hits (known malicious files)',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    // Artifacts
    {
      name: 'get_artifacts_by_type',
      description: 'Get all artifacts of a specific type',
      inputSchema: {
        type: 'object',
        properties: {
          artifactType: { type: 'string', description: 'Artifact type name' },
          limit: { type: 'number', default: 100 }
        },
        required: ['artifactType']
      }
    },
    {
      name: 'get_artifact_attributes',
      description: 'Get attributes associated with a specific artifact',
      inputSchema: {
        type: 'object',
        properties: {
          artifactId: { type: 'number', description: 'Artifact ID' }
        },
        required: ['artifactId']
      }
    },
    {
      name: 'get_most_common_artifact_types',
      description: 'Get the most common artifact types found',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 50 }
        }
      }
    },
    // Web Activity
    {
      name: 'get_web_bookmarks',
      description: 'Get web bookmarks that were found',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    {
      name: 'get_web_history',
      description: 'Get web history entries',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    {
      name: 'get_web_downloads',
      description: 'Get web downloads that occurred',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    // File Hashes
    {
      name: 'get_files_by_md5',
      description: 'Get files with specific MD5 hashes',
      inputSchema: {
        type: 'object',
        properties: {
          hashes: {
            type: 'array',
            items: { type: 'string' },
            description: 'Array of MD5 hashes'
          }
        },
        required: ['hashes']
      }
    },
    {
      name: 'get_files_by_sha256',
      description: 'Get files with specific SHA256 hashes',
      inputSchema: {
        type: 'object',
        properties: {
          hashes: {
            type: 'array',
            items: { type: 'string' },
            description: 'Array of SHA256 hashes'
          }
        },
        required: ['hashes']
      }
    },
    {
      name: 'get_duplicate_files',
      description: 'Get files with duplicate hashes (potential duplicates or copies)',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 100 }
        }
      }
    },
    // Timeline
    {
      name: 'get_timeline',
      description: 'Get a chronological timeline combining processes, file modifications, and events',
      inputSchema: {
        type: 'object',
        properties: {
          startTime: { type: 'number' },
          endTime: { type: 'number' },
          limit: { type: 'number', default: 5000 }
        },
        required: ['startTime', 'endTime']
      }
    },
    // Statistics
    {
      name: 'get_investigation_statistics',
      description: 'Get overall statistics for the investigation',
      inputSchema: { type: 'object', properties: {} }
    },
    {
      name: 'get_file_type_distribution',
      description: 'Get distribution of file types',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', default: 50 }
        }
      }
    }
  ];
}

export async function executeOtherTool(
  name: string,
  args: any,
  db: CyberTriageDatabase
): Promise<any> {
  switch (name) {
    case 'get_network_addresses': {
      const sql = `
        SELECT 
          ha.id,
          ha.address_type,
          ha.address,
          h.name as host_name,
          datetime(ham.time/1000, 'unixepoch') as time_active
        FROM tsk_host_addresses ha
        JOIN tsk_host_address_map ham ON ha.id = ham.addr_obj_id
        JOIN tsk_hosts h ON ham.host_id = h.id
        ORDER BY ham.time DESC
      `;
      return db.query(sql);
    }

    case 'get_dns_ip_mappings': {
      const sql = `
        SELECT 
          dns.address as dns_name,
          ip.address as ip_address,
          datetime(dns_ip.time/1000, 'unixepoch') as mapping_time
        FROM tsk_host_address_dns_ip_map dns_ip
        JOIN tsk_host_addresses dns ON dns_ip.dns_address_id = dns.id
        JOIN tsk_host_addresses ip ON dns_ip.ip_address_id = ip.id
        ORDER BY dns_ip.time DESC
      `;
      return db.query(sql);
    }

    case 'get_outbound_network_connections': {
      const { limit = 100 } = args;
      // Query web downloads and history from blackboard_artifacts to extract outbound connections
      // Extract hostname from JSON, resolve to IP via DNS mappings, and infer port from URL protocol
      const sql = `
        WITH web_connections AS (
          -- From web downloads
          SELECT 
            'Web Download' as connection_type,
            json_extract(ba_attr.value_text, '$.url') as url,
            json_extract(ba_attr.value_text, '$.remoteHostName') as hostname,
            CAST(json_extract(ba_attr.value_text, '$.remoteHostAddressObjectId') AS INTEGER) as host_address_id,
            json_extract(ba_attr.value_text, '$.userID') as user_id,
            json_extract(ba_attr.value_text, '$.path') as file_path,
            datetime(CAST(json_extract(ba_attr.value_text, '$.dateCreated') AS INTEGER)/1000, 'unixepoch') as connection_time,
            CASE 
              WHEN json_extract(ba_attr.value_text, '$.url') LIKE 'https://%' THEN 443
              WHEN json_extract(ba_attr.value_text, '$.url') LIKE 'http://%' THEN 80
              ELSE NULL
            END as port
          FROM blackboard_artifacts ba
          JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
          JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
          JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
          WHERE bat.type_name = 'TSK_WEB_DOWNLOAD'
            AND att.type_name = 'CT_JSON_DATA_ATTRIBUTE'
            AND ba_attr.value_text IS NOT NULL
            AND json_valid(ba_attr.value_text) = 1
            AND json_extract(ba_attr.value_text, '$.remoteHostName') IS NOT NULL
            AND json_extract(ba_attr.value_text, '$.remoteHostName') != 'about'
          
          UNION ALL
          
          -- From web history
          SELECT 
            'Web History' as connection_type,
            json_extract(ba_attr.value_text, '$.url') as url,
            json_extract(ba_attr.value_text, '$.remoteHostName') as hostname,
            CAST(json_extract(ba_attr.value_text, '$.remoteHostAddressObjectId') AS INTEGER) as host_address_id,
            json_extract(ba_attr.value_text, '$.userID') as user_id,
            NULL as file_path,
            datetime(CAST(json_extract(ba_attr.value_text, '$.dateAccessed') AS INTEGER)/1000, 'unixepoch') as connection_time,
            CASE 
              WHEN json_extract(ba_attr.value_text, '$.url') LIKE 'https://%' THEN 443
              WHEN json_extract(ba_attr.value_text, '$.url') LIKE 'http://%' THEN 80
              ELSE NULL
            END as port
          FROM blackboard_artifacts ba
          JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
          JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
          JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
          WHERE bat.type_name = 'TSK_WEB_HISTORY'
            AND att.type_name = 'CT_JSON_DATA_ATTRIBUTE'
            AND ba_attr.value_text IS NOT NULL
            AND json_valid(ba_attr.value_text) = 1
            AND json_extract(ba_attr.value_text, '$.remoteHostName') IS NOT NULL
            AND json_extract(ba_attr.value_text, '$.remoteHostName') != 'about'
        )
        SELECT DISTINCT
          wc.connection_type,
          wc.hostname as destination_hostname,
          COALESCE(ip_addr.address, 'N/A') as destination_ip,
          wc.port as destination_port,
          wc.user_id,
          wc.file_path,
          wc.url,
          wc.connection_time
        FROM web_connections wc
        LEFT JOIN tsk_host_addresses dns_addr ON wc.host_address_id = dns_addr.id
        LEFT JOIN tsk_host_address_dns_ip_map dns_ip ON dns_addr.id = dns_ip.dns_address_id
        LEFT JOIN tsk_host_addresses ip_addr ON dns_ip.ip_address_id = ip_addr.id AND ip_addr.address_type = 2
        WHERE wc.hostname IS NOT NULL
        ORDER BY wc.connection_time DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_usb_devices': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          di.artifact_obj_id,
          di.bus_type,
          di.vendor,
          di.product,
          di.vendor_id,
          di.product_id,
          di.serial_num,
          datetime(di.event_time/1000, 'unixepoch') as event_time,
          di.event_type,
          di.device_class,
          di.source
        FROM ct_device_instances di
        WHERE di.bus_type = 'USB'
        ORDER BY di.event_time DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_devices_by_time_range': {
      const { startTime, endTime, limit = 100 } = args;
      const sql = `
        SELECT 
          di.artifact_obj_id,
          di.bus_type,
          di.vendor,
          di.product,
          di.serial_num,
          datetime(di.event_time/1000, 'unixepoch') as event_time,
          di.event_type
        FROM ct_device_instances di
        WHERE di.event_time BETWEEN ? AND ?
        ORDER BY di.event_time DESC
        LIMIT ?
      `;
      return db.query(sql, [startTime, endTime, limit]);
    }

    case 'get_unsigned_files': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          ar.artifact_obj_id,
          ar.conclusion,
          ar.justification,
          ar.significance,
          ar.priority,
          f.name,
          CASE
            WHEN f.parent_path IS NULL OR f.parent_path = '' THEN f.name
            ELSE f.parent_path || f.name
          END as path,
          f.md5,
          f.sha256
        FROM tsk_analysis_results ar
        JOIN blackboard_artifacts ba ON ar.artifact_obj_id = ba.artifact_obj_id
        JOIN tsk_objects o ON ba.obj_id = o.obj_id
        JOIN tsk_files f ON o.obj_id = f.obj_id
        WHERE ar.conclusion IN ('Unsigned', 'Untrusted', 'CouldNotVerify', 'Verification Failure')
        ORDER BY ar.priority DESC, ar.significance DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_high_priority_artifacts': {
      const { minSignificance = 50, minPriority = 50, limit = 100 } = args;
      const sql = `
        SELECT 
          ar.artifact_obj_id,
          ar.conclusion,
          ar.significance,
          ar.priority,
          ar.justification,
          bat.display_name as artifact_type
        FROM tsk_analysis_results ar
        JOIN blackboard_artifacts ba ON ar.artifact_obj_id = ba.artifact_obj_id
        JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
        WHERE ar.significance > ? OR ar.priority > ?
        ORDER BY ar.priority DESC, ar.significance DESC
        LIMIT ?
      `;
      return db.query(sql, [minSignificance, minPriority, limit]);
    }

    case 'get_hashset_hits': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          ba.artifact_id,
          f.name,
          CASE
            WHEN f.parent_path IS NULL OR f.parent_path = '' THEN f.name
            ELSE f.parent_path || f.name
          END as path,
          f.md5,
          f.sha256,
          datetime(f.mtime/1000, 'unixepoch') as modified_time,
          ar.conclusion,
          ar.justification
        FROM blackboard_artifacts ba
        JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
        JOIN tsk_objects o ON ba.obj_id = o.obj_id
        JOIN tsk_files f ON o.obj_id = f.obj_id
        LEFT JOIN tsk_analysis_results ar ON ba.artifact_obj_id = ar.artifact_obj_id
        WHERE bat.type_name = 'TSK_HASHSET_HIT'
        ORDER BY f.mtime DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_artifacts_by_type': {
      const { artifactType, limit = 100 } = args;
      const sql = `
        SELECT 
          ba.artifact_id,
          bat.display_name as artifact_type,
          ba.obj_id,
          datetime(ba.artifact_obj_id) as artifact_time
        FROM blackboard_artifacts ba
        JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
        WHERE bat.type_name = ?
        ORDER BY ba.artifact_id DESC
        LIMIT ?
      `;
      return db.query(sql, [artifactType, limit]);
    }

    case 'get_artifact_attributes': {
      const { artifactId } = args;
      const sql = `
        SELECT 
          ba.artifact_id,
          bat.type_name as artifact_type,
          att.type_name as attribute_type,
          att.display_name as attribute_display_name,
          ba_attr.value_text,
          ba_attr.value_int32,
          ba_attr.value_int64,
          ba_attr.source,
          ba_attr.context
        FROM blackboard_artifacts ba
        JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
        JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
        JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
        WHERE ba.artifact_id = ?
        ORDER BY att.type_name
      `;
      return db.query(sql, [artifactId]);
    }

    case 'get_most_common_artifact_types': {
      const { limit = 50 } = args;
      const sql = `
        SELECT 
          bat.type_name,
          bat.display_name,
          COUNT(*) as count
        FROM blackboard_artifacts ba
        JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
        GROUP BY bat.type_name, bat.display_name
        ORDER BY count DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_web_bookmarks': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          ba.artifact_id,
          ba_attr.value_text as url,
          ba_attr.context as bookmark_name
        FROM blackboard_artifacts ba
        JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
        JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
        JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
        WHERE bat.type_name = 'TSK_WEB_BOOKMARK'
          AND att.type_name LIKE '%URL%'
        ORDER BY ba.artifact_id DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_web_history': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          ba.artifact_id,
          ba_attr.value_text as url,
          datetime(ba_attr.value_int64/1000, 'unixepoch') as visit_time,
          ba_attr.context
        FROM blackboard_artifacts ba
        JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
        JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
        JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
        WHERE bat.type_name = 'TSK_WEB_HISTORY'
        ORDER BY ba_attr.value_int64 DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_web_downloads': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          ba.artifact_id,
          ba_attr.value_text as download_url,
          ba_attr.context as file_path,
          datetime(ba_attr.value_int64/1000, 'unixepoch') as download_time
        FROM blackboard_artifacts ba
        JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
        JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
        JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
        WHERE bat.type_name = 'TSK_WEB_DOWNLOAD'
        ORDER BY ba_attr.value_int64 DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_files_by_md5': {
      const { hashes } = args;
      const placeholders = hashes.map(() => '?').join(',');
      const sql = `
        SELECT 
          obj_id,
          name,
          CASE
            WHEN parent_path IS NULL OR parent_path = '' THEN name
            ELSE parent_path || name
          END as path,
          md5,
          sha256,
          size,
          datetime(mtime/1000, 'unixepoch') as modified_time
        FROM tsk_files
        WHERE md5 IN (${placeholders})
      `;
      return db.query(sql, hashes);
    }

    case 'get_files_by_sha256': {
      const { hashes } = args;
      const placeholders = hashes.map(() => '?').join(',');
      const sql = `
        SELECT 
          obj_id,
          name,
          CASE
            WHEN parent_path IS NULL OR parent_path = '' THEN name
            ELSE parent_path || name
          END as path,
          md5,
          sha256,
          size,
          datetime(mtime/1000, 'unixepoch') as modified_time
        FROM tsk_files
        WHERE sha256 IN (${placeholders})
      `;
      return db.query(sql, hashes);
    }

    case 'get_duplicate_files': {
      const { limit = 100 } = args;
      const sql = `
        SELECT 
          md5,
          sha256,
          COUNT(*) as file_count,
          GROUP_CONCAT(
            CASE
              WHEN parent_path IS NULL OR parent_path = '' THEN name
              ELSE parent_path || name
            END,
            ' | '
          ) as file_paths
        FROM tsk_files
        WHERE md5 IS NOT NULL AND md5 != ''
        GROUP BY md5, sha256
        HAVING file_count > 1
        ORDER BY file_count DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    case 'get_timeline': {
      const { startTime, endTime, limit = 5000 } = args;
      const sql = `
        SELECT 
          'Process' as event_type,
          pc.name as item_name,
          pc.path as item_path,
          datetime(pi.start_time/1000, 'unixepoch') as event_time,
          pi.user_id
        FROM ct_process_instances pi
        JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
        WHERE pi.start_time IS NOT NULL AND pi.start_time BETWEEN ? AND ?
        UNION ALL
        SELECT 
          'File' as event_type,
          f.name,
          CASE
            WHEN f.parent_path IS NULL OR f.parent_path = '' THEN f.name
            ELSE f.parent_path || f.name
          END as item_path,
          datetime(f.mtime/1000, 'unixepoch') as event_time,
          NULL as user_id
        FROM tsk_files f
        WHERE f.mtime IS NOT NULL AND f.mtime > 0 AND f.mtime BETWEEN ? AND ?
        UNION ALL
        SELECT 
          'Event' as event_type,
          CAST(we.event_id AS TEXT),
          we.log_name,
          datetime(we.timestamp/1000, 'unixepoch') as event_time,
          we.user_id
        FROM ct_windows_events we
        WHERE we.timestamp IS NOT NULL AND we.timestamp BETWEEN ? AND ?
        ORDER BY event_time DESC
        LIMIT ?
      `;
      return db.query(sql, [startTime, endTime, startTime, endTime, startTime, endTime, limit]);
    }

    case 'get_investigation_statistics': {
      const sql = `
        SELECT 
          'Total Files' as metric,
          COUNT(*) as count
        FROM tsk_files
        UNION ALL
        SELECT 
          'Total Processes',
          COUNT(*)
        FROM ct_process_instances
        UNION ALL
        SELECT 
          'Total Windows Events',
          COUNT(*)
        FROM ct_windows_events
        UNION ALL
        SELECT 
          'Total Artifacts',
          COUNT(*)
        FROM blackboard_artifacts
        UNION ALL
        SELECT 
          'Total Users',
          COUNT(*)
        FROM tsk_os_accounts
        UNION ALL
        SELECT 
          'Total Devices',
          COUNT(*)
        FROM ct_device_instances
        UNION ALL
        SELECT 
          'High Priority Artifacts',
          COUNT(*)
        FROM tsk_analysis_results
        WHERE priority > 50 OR significance > 50
      `;
      return db.query(sql);
    }

    case 'get_file_type_distribution': {
      const { limit = 50 } = args;
      const sql = `
        SELECT 
          extension,
          COUNT(*) as count,
          SUM(size) as total_size
        FROM tsk_files
        WHERE extension IS NOT NULL AND extension != ''
        GROUP BY extension
        ORDER BY count DESC
        LIMIT ?
      `;
      return db.query(sql, [limit]);
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}
